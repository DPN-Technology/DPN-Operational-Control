from __future__ import annotations

import json
import os
import platform
import secrets
import hashlib
import hmac
import base64
import struct
import urllib.parse
import socket
import sqlite3
import threading
import time
import uuid
import urllib.request
import urllib.error
from contextlib import asynccontextmanager
import jwt
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Any, Literal

import psutil
from fastapi import FastAPI, Header, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, ConfigDict
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from app.control_contract import load_control_contract
from app.github_security_collector import collect_all_managed_repositories
from app.repository_security import (
    initialize_repository_security_schema,
    record_deployment_identity,
    repository_security_summary,
    upsert_managed_repository,
)

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
PACKAGE_ROOT = BASE_DIR.parent


def runtime_data_dir() -> Path:
    explicit = os.getenv("DPN_OC_DATA_DIR")
    if explicit:
        p = Path(explicit)
    elif platform.system() == "Windows" and os.getenv("PROGRAMDATA"):
        p = Path(os.environ["PROGRAMDATA"]) / "DPN Technology" / "Operational Control"
    else:
        p = PACKAGE_ROOT / "runtime_data"
    p.mkdir(parents=True, exist_ok=True)
    return p


DATA_DIR = runtime_data_dir()
DB_PATH = DATA_DIR / "operational_control.db"
CONFIG_PATH = DATA_DIR / "control_config.json"


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def epoch() -> float:
    return time.time()


def load_config() -> dict[str, Any]:
    if CONFIG_PATH.exists():
        try:
            return json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        except Exception:
            pass
    cfg = {
        "instance_id": f"DPN-OC-{uuid.uuid4().hex[:8].upper()}",
        "agent_key": secrets.token_urlsafe(32),
        "bind_host": os.getenv("DPN_OC_HOST", "127.0.0.1"),
        "bind_port": int(os.getenv("DPN_OC_PORT", "8844")),
        "database_mode": "sqlite-local",
        "postgres_migration_prepared": True,
        "telemetry_interval_seconds": 5,
        "telemetry_retention_samples": 7200,
        "auto_incident_on_critical": True,
        "event_log_retention": 5000,
        "integration_event_retention": 10000,
        "workflow_event_retention": 10000,
        "workflow_engine_enabled": True,
        "workflow_max_concurrent_runs": 20,
        "session_hours": 12,
        "mfa_required_clearance": 3,
        "identity_issuer": "https://identity.dpn.local",
        "trusted_device_days": 30,
        "legacy_agent_key_enabled": True,
        "privileged_commands_enabled": False,
        "password_pepper": secrets.token_urlsafe(32),
        "agent_master_key": secrets.token_urlsafe(48),
        "integration_master_key": secrets.token_urlsafe(48),
        "oidc_access_token_minutes": 15,
        "oidc_refresh_token_days": 30,
        "device_code_minutes": 10,
    }
    CONFIG_PATH.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    return cfg


CONFIG = load_config()
_config_changed = False
for _k, _default in {
    "session_hours": 12,
    "mfa_required_clearance": 3,
    "identity_issuer": "https://identity.dpn.local",
    "trusted_device_days": 30,
    "legacy_agent_key_enabled": True,
    "privileged_commands_enabled": False,
    "password_pepper": None,
    "agent_master_key": None,
    "integration_master_key": None,
    "integration_event_retention": 10000,
    "workflow_event_retention": 10000,
    "workflow_engine_enabled": True,
    "workflow_max_concurrent_runs": 20,
    "oidc_access_token_minutes": 15,
    "oidc_refresh_token_days": 30,
    "device_code_minutes": 10,
}.items():
    if _k not in CONFIG:
        CONFIG[_k] = secrets.token_urlsafe(48) if _default is None else _default
        _config_changed = True
if _config_changed:
    CONFIG_PATH.write_text(json.dumps(CONFIG, indent=2), encoding="utf-8")
if CONFIG.get("identity_issuer") == "dpn://identity":
    CONFIG["identity_issuer"] = "https://identity.dpn.local"
    CONFIG_PATH.write_text(json.dumps(CONFIG, indent=2), encoding="utf-8")

VERSION = "0.13.0"

@asynccontextmanager
async def lifespan(_: FastAPI):
    global _telemetry_thread_started
    init_db()
    # Register the embedded Control Server synchronously so workflows and the UI
    # have a valid local target before the background telemetry loop's first tick.
    try:
        conn = db()
        upsert_asset(conn, collect_local_metrics())
        conn.commit()
        conn.close()
    except Exception:
        pass
    if not _telemetry_thread_started:
        _telemetry_thread_started = True
        threading.Thread(target=telemetry_loop, name="DPN-OC-Telemetry", daemon=True).start()
    yield


app = FastAPI(title="DPN Operational Control", version=VERSION, lifespan=lifespan)
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


def db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=10, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def rows(conn: sqlite3.Connection, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
    return [dict(r) for r in conn.execute(sql, params)]



PBKDF2_ITERATIONS = 310_000
SESSION_PUBLIC_PATHS = {
    "/api/v1/health",
    "/api/v1/setup/status",
    "/api/v1/setup/bootstrap",
    "/api/v1/auth/login",
    "/api/v1/agents/enroll",
    "/api/v1/oauth/token",
    "/api/v1/oauth/device/code",
    "/api/v1/oauth/device/token",
    "/api/v1/oauth/introspect",
    "/api/v1/oauth/revoke",
    "/identity/.well-known/openid-configuration",
    "/identity/jwks",
}


def _b64e(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def _b64d(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))



IDENTITY_PRIVATE_KEY_PATH = DATA_DIR / "identity_signing_key.pem"
IDENTITY_PUBLIC_KEY_PATH = DATA_DIR / "identity_signing_public.pem"

def ensure_identity_signing_key() -> None:
    if IDENTITY_PRIVATE_KEY_PATH.exists() and IDENTITY_PUBLIC_KEY_PATH.exists():
        return
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    IDENTITY_PRIVATE_KEY_PATH.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    IDENTITY_PUBLIC_KEY_PATH.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))

def identity_private_key():
    ensure_identity_signing_key()
    return serialization.load_pem_private_key(IDENTITY_PRIVATE_KEY_PATH.read_bytes(), password=None)

def identity_public_key():
    ensure_identity_signing_key()
    return serialization.load_pem_public_key(IDENTITY_PUBLIC_KEY_PATH.read_bytes())

def identity_kid() -> str:
    der = identity_public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()[:16]

def _int_b64(value: int) -> str:
    return _b64e(value.to_bytes((value.bit_length()+7)//8, "big"))

def jwk_document() -> dict[str, Any]:
    nums = identity_public_key().public_numbers()
    return {"keys":[{"kty":"RSA","use":"sig","alg":"RS256","kid":identity_kid(),"n":_int_b64(nums.n),"e":_int_b64(nums.e)}]}

def issue_identity_jwt(subject: str, audience: str, scopes: list[str], claims: dict[str,Any] | None = None, minutes: int | None = None) -> tuple[str,str]:
    now = datetime.now(timezone.utc); jti=f"JWT-{uuid.uuid4().hex.upper()}"; exp=now+timedelta(minutes=minutes or int(CONFIG.get("oidc_access_token_minutes",15)))
    payload={"iss":CONFIG.get("identity_issuer","dpn://identity"),"sub":subject,"aud":audience,"iat":int(now.timestamp()),"nbf":int(now.timestamp()),"exp":int(exp.timestamp()),"jti":jti,"scope":" ".join(scopes)}
    payload.update(claims or {})
    token=jwt.encode(payload, identity_private_key(), algorithm="RS256", headers={"kid":identity_kid(),"typ":"JWT"})
    return token,jti

def oauth_secret_hash(value: str) -> str:
    return hashlib.sha256((str(CONFIG["password_pepper"])+value).encode()).hexdigest()

def verify_pkce(verifier: str, challenge: str, method: str="S256") -> bool:
    if not challenge or method != "S256" or not 43 <= len(verifier) <= 128:
        return False
    calc=_b64e(hashlib.sha256(verifier.encode()).digest())
    return secrets.compare_digest(calc,challenge)


def validate_oauth_scopes(client: sqlite3.Row, scope: str) -> list[str]:
    requested = list(dict.fromkeys(scope.split()))
    allowed = set(json.loads(client["scopes_json"] or "[]")) | {"openid", "profile"}
    if not requested or any(value not in allowed for value in requested):
        raise HTTPException(status_code=403, detail="Requested scope is not allowed for this application")
    return requested

def password_digest(password: str, salt: bytes | None = None) -> tuple[str, str]:
    salt = salt or secrets.token_bytes(18)
    material = (password + str(CONFIG["password_pepper"])).encode("utf-8")
    digest = hashlib.pbkdf2_hmac("sha256", material, salt, PBKDF2_ITERATIONS, dklen=32)
    return _b64e(salt), _b64e(digest)


def password_matches(password: str, salt_text: str, expected: str) -> bool:
    try:
        _, actual = password_digest(password, _b64d(salt_text))
        return secrets.compare_digest(actual, expected)
    except Exception:
        return False


def token_hash(token: str) -> str:
    return hashlib.sha256((str(CONFIG["password_pepper"]) + token).encode("utf-8")).hexdigest()


def recovery_hash(code: str) -> str:
    return hashlib.sha256((str(CONFIG["password_pepper"]) + code.upper().replace("-", "")).encode("utf-8")).hexdigest()


def save_config() -> None:
    CONFIG_PATH.write_text(json.dumps(CONFIG, indent=2), encoding="utf-8")


def identity_client_secret(client_id: str, version: int = 1) -> str:
    material = f"identity-client:{client_id}:{version}".encode("utf-8")
    digest = hmac.new(str(CONFIG["integration_master_key"]).encode("utf-8"), material, hashlib.sha256).digest()
    return _b64e(digest)


def totp_code(secret: str, for_time: int | None = None) -> str:
    counter = int((for_time or int(time.time())) // 30)
    key = base64.b32decode(secret.upper() + "=" * (-len(secret) % 8))
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    binary = ((digest[offset] & 0x7F) << 24) | (digest[offset + 1] << 16) | (digest[offset + 2] << 8) | digest[offset + 3]
    return f"{binary % 1_000_000:06d}"


def verify_totp(secret: str, code: str) -> bool:
    code = "".join(ch for ch in str(code) if ch.isdigit())
    if len(code) != 6:
        return False
    now = int(time.time())
    return any(secrets.compare_digest(totp_code(secret, now + step * 30), code) for step in (-1, 0, 1))


def permissions_for_principal(conn: sqlite3.Connection, principal_id: str) -> tuple[list[str], int, list[str]]:
    role_rows = rows(conn, "SELECT DISTINCT r.* FROM roles r WHERE EXISTS (SELECT 1 FROM principal_roles pr WHERE pr.role_id=r.role_id AND pr.principal_id=?) OR EXISTS (SELECT 1 FROM identity_group_roles gr JOIN identity_groups g ON g.group_id=gr.group_id AND g.status='ACTIVE' JOIN identity_group_members gm ON gm.group_id=gr.group_id WHERE gr.role_id=r.role_id AND gm.principal_id=?)", (principal_id,principal_id))
    permissions: set[str] = set()
    clearance = 0
    role_ids = []
    for role in role_rows:
        role_ids.append(role["role_id"])
        clearance = max(clearance, int(role.get("clearance") or 0))
        try:
            permissions.update(json.loads(role.get("permissions_json") or "[]"))
        except Exception:
            pass
    return sorted(permissions), clearance, sorted(set(role_ids))


def ensure_active_identity_admin(conn: sqlite3.Connection) -> None:
    """Keep at least one active, credentialed identity administrator after RBAC edits."""
    for row in conn.execute("SELECT p.principal_id FROM principals p JOIN credentials c ON c.principal_id=p.principal_id WHERE p.status='ACTIVE'"):
        permissions, clearance, _ = permissions_for_principal(conn, row["principal_id"])
        if clearance >= 4 and ("*" in permissions or "identity.admin" in permissions):
            return
    conn.rollback()
    conn.close()
    raise HTTPException(status_code=409, detail="At least one active Level 4 identity administrator is required")


def security_audit(conn: sqlite3.Connection, principal_id: str | None, event_type: str, outcome: str, detail: str = "", ip_address: str = "") -> None:
    conn.execute(
        "INSERT INTO security_audit(audit_id,principal_id,event_type,outcome,detail,ip_address,created_at) VALUES(?,?,?,?,?,?,?)",
        (f"AUD-{uuid.uuid4().hex[:12].upper()}", principal_id, event_type, outcome, detail[:1200], ip_address, utcnow()),
    )


def session_identity(conn: sqlite3.Connection, raw_token: str) -> dict[str, Any] | None:
    row = conn.execute(
        "SELECT s.*,p.display_name,p.email,p.title,p.department,p.must_change_password,p.status principal_status,c.username,c.mfa_enabled FROM sessions s JOIN principals p ON p.principal_id=s.principal_id LEFT JOIN credentials c ON c.principal_id=s.principal_id WHERE s.token_hash=? AND s.revoked=0",
        (token_hash(raw_token),),
    ).fetchone()
    if not row:
        return None
    item = dict(row)
    try:
        expires = datetime.fromisoformat(item["expires_at"].replace("Z", "+00:00"))
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=timezone.utc)
        if expires <= datetime.now(timezone.utc) or item.get("principal_status") != "ACTIVE":
            return None
    except Exception:
        return None
    perms, clearance, role_ids = permissions_for_principal(conn, item["principal_id"])
    return {
        "principal_id": item["principal_id"],
        "display_name": item["display_name"],
        "username": item.get("username") or "",
        "email": item.get("email") or "",
        "title": item.get("title") or "",
        "department": item.get("department") or "",
        "must_change_password": bool(item.get("must_change_password")),
        "clearance": clearance,
        "roles": role_ids,
        "permissions": perms,
        "mfa_enabled": bool(item.get("mfa_enabled")),
        "session_id": item["session_id"],
        "expires_at": item["expires_at"],
    }


def has_permission(identity: dict[str, Any] | None, permission: str, clearance: int = 0) -> bool:
    if not identity:
        return False
    if int(identity.get("clearance") or 0) < clearance:
        return False
    mfa_gate = int(CONFIG.get("mfa_required_clearance", 3) or 0)
    if clearance >= mfa_gate and mfa_gate > 0 and not bool(identity.get("mfa_enabled")):
        return False
    permissions = set(identity.get("permissions") or [])
    return "*" in permissions or permission in permissions


def required_permission(method: str, path: str) -> tuple[str | None, int]:
    method = method.upper()
    if path.startswith("/api/v1/identity") and path != "/api/v1/identity/discovery":
        return "identity.admin", 4
    if path.startswith("/api/v1/repositories/security"):
        if method == "GET":
            return None, 0
        return "security.admin", 4
    if path.startswith("/api/v1/releases/trust") and method == "GET":
        return None, 0
    if path.startswith("/api/v1/security"):
        return "security.admin", 4
    # Health/topology reads are safe for any authenticated operator.  Mutating
    # the Integration Fabric still remains a Level 3 action below.
    if path in {"/api/v1/integrations", "/api/v1/programs", "/api/v1/programs/health", "/api/v1/program-health"} and method == "GET":
        return None, 0
    if path == "/api/v1/programs/link" and method == "POST":
        return "integrations.manage", 3
    if path.startswith("/api/v1/integrations/") and path.endswith("/credential"):
        return "integrations.manage", 3
    if path == "/api/v1/bootstrap-agent":
        return "agents.enroll", 3
    if path.startswith("/api/v1/topology/projects/") and path.endswith("/notes") and method == "POST":
        return "projects.manage", 3
    if path.startswith("/api/v1/projects") and method in {"POST", "PATCH", "DELETE"}:
        return "projects.manage", 3
    if path == "/api/v1/heartbeat" and method == "POST":
        return "services.manage", 3
    if path == "/api/v1/services" and method == "POST":
        return "services.manage", 3
    if path.startswith("/api/v1/services") and method in {"POST", "PATCH", "DELETE"}:
        return "services.manage", 3
    if path.startswith("/api/v1/assets") and method in {"POST", "PATCH", "DELETE"}:
        return "services.manage", 3
    if path.startswith("/api/v1/service-dependencies") and method in {"POST", "PATCH", "DELETE"}:
        return "services.manage", 3
    if path.startswith("/api/v1/agent-enrollment"):
        return "agents.enroll", 3
    if path.startswith("/api/v1/alert-rules") and method in {"POST", "PATCH", "DELETE"}:
        return "alerts.manage", 3
    if path.startswith("/api/v1/maintenance") and method in {"POST", "PATCH", "DELETE"}:
        return "maintenance.manage", 3
    if path.startswith("/api/v1/incidents") and method in {"POST", "PATCH", "DELETE"}:
        return "incidents.manage", 3
    if path.startswith("/api/v1/notification-routes") and method in {"POST", "PATCH", "DELETE"}:
        return "notifications.manage", 3
    if (path.startswith("/api/v1/integrations") or path.startswith("/api/v1/integration-routes")) and method in {"POST", "PATCH", "DELETE"}:
        return "integrations.manage", 3
    if path.startswith("/api/v1/workflow-runs/") and path.endswith("/approve") and method == "POST":
        return "automation.approve", 3
    if path.startswith("/api/v1/workflows/") and path.endswith("/run") and method == "POST":
        return "automation.run", 2
    if path.startswith("/api/v1/workflows") and method in {"POST", "PATCH", "DELETE"}:
        return "automation.manage", 3
    if path.startswith("/api/v1/workflow-runs") and method in {"POST", "PATCH", "DELETE"}:
        return "automation.run", 2
    return None, 0


@app.middleware("http")
async def identity_boundary(request: Request, call_next):
    path = request.url.path
    if request.method == "OPTIONS" or path == "/" or path.startswith("/static/") or path in SESSION_PUBLIC_PATHS or path.startswith("/api/v1/agents/") or (request.method == "POST" and path in {"/api/v1/integration-bus/events", "/api/v1/integration-bus/inbox", "/api/v1/integration-bus/ack"}):
        return await call_next(request)
    if not path.startswith("/api/v1/"):
        return await call_next(request)
    auth = request.headers.get("Authorization", "")
    raw_token = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
    conn = db()
    identity = session_identity(conn, raw_token) if raw_token else None
    if not identity:
        conn.close()
        return JSONResponse({"detail": "Authentication required", "code": "AUTH_REQUIRED"}, status_code=401)
    conn.execute("UPDATE sessions SET last_seen=? WHERE session_id=?", (utcnow(), identity["session_id"]))
    if identity.get("must_change_password") and path not in {"/api/v1/auth/me", "/api/v1/auth/profile", "/api/v1/auth/change-password", "/api/v1/auth/logout"}:
        conn.commit(); conn.close()
        return JSONResponse({"detail": "Password change required before continuing", "code": "PASSWORD_CHANGE_REQUIRED"}, status_code=403)
    permission, clearance = required_permission(request.method, path)
    if permission and not has_permission(identity, permission, clearance):
        mfa_gate = int(CONFIG.get("mfa_required_clearance", 3) or 0)
        level = int(identity.get("clearance") or 0)
        missing_mfa = bool(mfa_gate > 0 and clearance >= mfa_gate and level >= clearance and not bool(identity.get("mfa_enabled")))
        if missing_mfa:
            detail = f"Level {level} authorization confirmed, but MFA is required for this administrative action"
            code = "MFA_REQUIRED"
        elif level < clearance:
            detail = f"Level {clearance} clearance required; current identity is Level {level}"
            code = "CLEARANCE_DENIED"
        else:
            detail = f"Permission {permission} is required for this action"
            code = "PERMISSION_DENIED"
        security_audit(conn, identity["principal_id"], "AUTHORIZATION_DENIED", "DENIED", f"{request.method} {path} requires {permission} / L{clearance} // {code}", request.client.host if request.client else "")
        conn.commit(); conn.close()
        return JSONResponse({"detail": detail, "code": code, "required_permission": permission, "required_clearance": clearance, "current_clearance": level, "mfa_required": missing_mfa}, status_code=403)
    conn.commit(); conn.close()
    request.state.identity = identity
    return await call_next(request)

def unified_event_stream(conn: sqlite3.Connection, limit: int = 200) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for e in rows(conn, "SELECT * FROM events ORDER BY id DESC LIMIT 250"):
        out.append({"stream_id":f"OPS-{e['id']}","source_type":"OPERATIONS","severity":"INFO","source":e["source"],"event_type":e["event_type"].upper(),"message":e["message"],"created_at":e["created_at"],"asset_id":""})
    for e in rows(conn, "SELECT * FROM event_logs ORDER BY id DESC LIMIT 250"):
        sev = "CRITICAL" if e["level"] == "CRITICAL" else "HIGH" if e["level"] == "ERROR" else "WARNING" if e["level"] == "WARNING" else "INFO"
        out.append({"stream_id":e["event_key"],"source_type":"WINDOWS","severity":sev,"source":e["asset_id"],"event_type":f"{e['provider']} / {e['event_id']}","message":e["message"],"created_at":e["occurred_at"],"asset_id":e["asset_id"]})
    for e in rows(conn, "SELECT * FROM security_audit ORDER BY id DESC LIMIT 160"):
        sev = "HIGH" if e["outcome"] in {"FAILED","DENIED","REJECTED"} else "INFO"
        out.append({"stream_id":e["audit_id"],"source_type":"SECURITY","severity":sev,"source":e.get("principal_id") or "DPN Identity","event_type":e["event_type"],"message":e["detail"] or e["outcome"],"created_at":e["created_at"],"asset_id":""})
    for e in rows(conn, "SELECT * FROM integration_events ORDER BY id DESC LIMIT 160"):
        out.append({"stream_id":e["event_id"],"source_type":"INTEGRATION","severity":e["severity"],"source":e["integration_id"],"event_type":e["event_type"],"message":f"{e['topic']} // {e['latency_ms']} ms","created_at":e["created_at"],"asset_id":""})
    for e in rows(conn, "SELECT * FROM workflow_events ORDER BY id DESC LIMIT 160"):
        sev = "HIGH" if e["event_type"] in {"FAILED","BLOCKED","CANCELLED"} else "INFO"
        out.append({"stream_id":e["event_id"],"source_type":"AUTOMATION","severity":sev,"source":e["run_id"],"event_type":e["event_type"],"message":e["message"],"created_at":e["created_at"],"asset_id":""})
    for e in rows(conn, "SELECT * FROM incident_events ORDER BY id DESC LIMIT 160"):
        out.append({"stream_id":f"INC-EVT-{e['id']}","source_type":"INCIDENT","severity":"HIGH","source":e["incident_id"],"event_type":e["event_type"],"message":e["message"],"created_at":e["created_at"],"asset_id":""})
    out.sort(key=lambda x: str(x.get("created_at") or ""), reverse=True)
    return out[:limit]


def zero_trust_posture(conn: sqlite3.Connection) -> dict[str, Any]:
    principals = rows(conn, "SELECT p.principal_id,p.status,c.mfa_enabled,c.last_login_at FROM principals p LEFT JOIN credentials c ON c.principal_id=p.principal_id")
    active = [p for p in principals if p["status"] == "ACTIVE"]
    mfa_count = sum(1 for p in active if p.get("mfa_enabled"))
    agents = rows(conn, "SELECT * FROM agent_identities")
    stale_agents = 0
    now = datetime.now(timezone.utc)
    for a in agents:
        if not a.get("last_seen"): continue
        try:
            dt=datetime.fromisoformat(str(a["last_seen"]).replace("Z","+00:00")); dt=dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
            if (now-dt).total_seconds()>300: stale_agents+=1
        except Exception: pass
    recent_audit = rows(conn, "SELECT * FROM security_audit ORDER BY id DESC LIMIT 100")
    failed = sum(1 for a in recent_audit if a["outcome"] in {"FAILED","DENIED","REJECTED"})
    score = 100
    if active and mfa_count < len(active): score -= min(20, (len(active)-mfa_count)*4)
    if CONFIG.get("legacy_agent_key_enabled", True): score -= 15
    score -= min(15, stale_agents*5)
    score -= min(10, failed)
    score=max(0,score)
    return {
        "score":score,"active_principals":len(active),"mfa_enabled":mfa_count,"mfa_adoption":round((mfa_count/(len(active) or 1))*100),
        "agents":len(agents),"stale_agents":stale_agents,"recent_security_failures":failed,
        "policies":{
            "session_hours":int(CONFIG.get("session_hours",12)),
            "mfa_required_clearance":int(CONFIG.get("mfa_required_clearance",3)),
            "legacy_agent_key_enabled":bool(CONFIG.get("legacy_agent_key_enabled",True)),
            "privileged_commands_enabled":bool(CONFIG.get("privileged_commands_enabled",False)),
            "workflow_engine_enabled":bool(CONFIG.get("workflow_engine_enabled",True)),
            "trusted_device_days":int(CONFIG.get("trusted_device_days",30)),
        },
        "controls":[
            {"name":"Identity Boundary","state":"ENFORCED","detail":"Bearer sessions + RBAC + clearance"},
            {"name":"MFA Administrative Gate","state":f"LEVEL {CONFIG.get('mfa_required_clearance',3)}+","detail":"MFA required for high-clearance writes"},
            {"name":"Agent Identity","state":"ACTIVE","detail":"Per-agent credentials + nonce replay defense"},
            {"name":"Signed Command Pipeline","state":"ARMED","detail":"Expiry, approvals, HMAC signatures"},
            {"name":"Legacy Shared Agent Key","state":"ENABLED" if CONFIG.get("legacy_agent_key_enabled",True) else "DISABLED","detail":"Disable after all agents are uniquely enrolled"},
            {"name":"Privileged Execution","state":"ENABLED" if CONFIG.get("privileged_commands_enabled",False) else "LOCKED","detail":"Independent approval still applies"},
        ]
    }


def init_db() -> None:
    conn = db()
    cur = conn.cursor()
    cur.executescript(
        """
        CREATE TABLE IF NOT EXISTS projects (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            project_id TEXT UNIQUE NOT NULL,
            name TEXT NOT NULL,
            category TEXT NOT NULL,
            status TEXT NOT NULL,
            health INTEGER NOT NULL,
            version TEXT NOT NULL,
            owner TEXT NOT NULL,
            environment TEXT NOT NULL,
            description TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS services (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            service_id TEXT UNIQUE NOT NULL,
            project_id TEXT NOT NULL,
            name TEXT NOT NULL,
            host TEXT NOT NULL,
            status TEXT NOT NULL,
            health INTEGER NOT NULL,
            latency INTEGER NOT NULL,
            last_heartbeat TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            alert_id TEXT UNIQUE NOT NULL,
            severity TEXT NOT NULL,
            title TEXT NOT NULL,
            source TEXT NOT NULL,
            status TEXT NOT NULL,
            detail TEXT NOT NULL,
            created_at TEXT NOT NULL,
            acknowledged_at TEXT
        );
        CREATE TABLE IF NOT EXISTS incidents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_id TEXT UNIQUE NOT NULL,
            title TEXT NOT NULL,
            severity TEXT NOT NULL,
            status TEXT NOT NULL,
            commander TEXT NOT NULL,
            affected TEXT NOT NULL,
            started_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_type TEXT NOT NULL,
            source TEXT NOT NULL,
            message TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS assets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            asset_id TEXT UNIQUE NOT NULL,
            hostname TEXT NOT NULL,
            asset_type TEXT NOT NULL,
            os_name TEXT NOT NULL,
            os_version TEXT NOT NULL,
            ip_address TEXT NOT NULL,
            status TEXT NOT NULL,
            health INTEGER NOT NULL,
            cpu REAL NOT NULL DEFAULT 0,
            memory REAL NOT NULL DEFAULT 0,
            disk REAL NOT NULL DEFAULT 0,
            network_rx_bps REAL NOT NULL DEFAULT 0,
            network_tx_bps REAL NOT NULL DEFAULT 0,
            uptime_seconds INTEGER NOT NULL DEFAULT 0,
            agent_version TEXT NOT NULL DEFAULT '',
            last_seen TEXT NOT NULL,
            metadata_json TEXT NOT NULL DEFAULT '{}'
        );
        CREATE TABLE IF NOT EXISTS telemetry_samples (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            asset_id TEXT NOT NULL,
            cpu REAL NOT NULL,
            memory REAL NOT NULL,
            disk REAL NOT NULL,
            network_rx_bps REAL NOT NULL,
            network_tx_bps REAL NOT NULL,
            latency REAL NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_telemetry_asset_id ON telemetry_samples(asset_id,id DESC);
        CREATE TABLE IF NOT EXISTS alert_rules (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            rule_id TEXT UNIQUE NOT NULL,
            name TEXT NOT NULL,
            metric TEXT NOT NULL,
            operator TEXT NOT NULL,
            threshold REAL NOT NULL,
            severity TEXT NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 1,
            scope TEXT NOT NULL DEFAULT '*',
            description TEXT NOT NULL DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS commands (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            command_id TEXT UNIQUE NOT NULL,
            asset_id TEXT NOT NULL,
            action TEXT NOT NULL,
            status TEXT NOT NULL,
            requested_by TEXT NOT NULL,
            parameters_json TEXT NOT NULL DEFAULT '{}',
            result_json TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL,
            completed_at TEXT
        );
        CREATE TABLE IF NOT EXISTS maintenance_windows (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            maintenance_id TEXT UNIQUE NOT NULL,
            target_type TEXT NOT NULL,
            target_id TEXT NOT NULL,
            title TEXT NOT NULL,
            reason TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'SCHEDULED',
            starts_at TEXT NOT NULL,
            ends_at TEXT NOT NULL,
            created_by TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS discovered_services (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            asset_id TEXT NOT NULL,
            service_name TEXT NOT NULL,
            display_name TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'UNKNOWN',
            start_type TEXT NOT NULL DEFAULT '',
            pid INTEGER NOT NULL DEFAULT 0,
            observed_at TEXT NOT NULL,
            UNIQUE(asset_id,service_name)
        );
        CREATE TABLE IF NOT EXISTS event_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_key TEXT UNIQUE NOT NULL,
            asset_id TEXT NOT NULL,
            channel TEXT NOT NULL,
            provider TEXT NOT NULL DEFAULT '',
            event_id INTEGER NOT NULL DEFAULT 0,
            level TEXT NOT NULL DEFAULT 'INFORMATION',
            message TEXT NOT NULL,
            occurred_at TEXT NOT NULL,
            ingested_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_event_logs_asset_time ON event_logs(asset_id,id DESC);
        CREATE TABLE IF NOT EXISTS notification_routes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            route_id TEXT UNIQUE NOT NULL,
            name TEXT NOT NULL,
            channel TEXT NOT NULL,
            minimum_severity TEXT NOT NULL DEFAULT 'HIGH',
            enabled INTEGER NOT NULL DEFAULT 1,
            config_json TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS notification_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            notification_id TEXT UNIQUE NOT NULL,
            route_id TEXT NOT NULL,
            alert_id TEXT,
            status TEXT NOT NULL,
            detail TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS roles (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            role_id TEXT UNIQUE NOT NULL,
            name TEXT NOT NULL,
            clearance INTEGER NOT NULL DEFAULT 1,
            permissions_json TEXT NOT NULL DEFAULT '[]'
        );
        CREATE TABLE IF NOT EXISTS principals (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            principal_id TEXT UNIQUE NOT NULL,
            display_name TEXT NOT NULL,
            principal_type TEXT NOT NULL DEFAULT 'USER',
            status TEXT NOT NULL DEFAULT 'ACTIVE',
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS principal_roles (
            principal_id TEXT NOT NULL,
            role_id TEXT NOT NULL,
            PRIMARY KEY(principal_id,role_id)
        );
        CREATE TABLE IF NOT EXISTS credentials (
            principal_id TEXT PRIMARY KEY,
            username TEXT UNIQUE NOT NULL,
            password_salt TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            mfa_secret TEXT NOT NULL DEFAULT '',
            mfa_enabled INTEGER NOT NULL DEFAULT 0,
            failed_attempts INTEGER NOT NULL DEFAULT 0,
            locked_until TEXT,
            password_changed_at TEXT NOT NULL,
            last_login_at TEXT
        );
        CREATE TABLE IF NOT EXISTS sessions (
            session_id TEXT PRIMARY KEY,
            principal_id TEXT NOT NULL,
            token_hash TEXT UNIQUE NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            ip_address TEXT NOT NULL DEFAULT '',
            user_agent TEXT NOT NULL DEFAULT '',
            revoked INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS idx_sessions_token ON sessions(token_hash);
        CREATE TABLE IF NOT EXISTS recovery_codes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            principal_id TEXT NOT NULL,
            code_hash TEXT NOT NULL,
            created_at TEXT NOT NULL,
            used_at TEXT
        );
        CREATE TABLE IF NOT EXISTS security_audit (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            audit_id TEXT UNIQUE NOT NULL,
            principal_id TEXT,
            event_type TEXT NOT NULL,
            outcome TEXT NOT NULL,
            detail TEXT NOT NULL DEFAULT '',
            ip_address TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_security_audit_time ON security_audit(id DESC);
        CREATE TABLE IF NOT EXISTS agent_identities (
            agent_id TEXT PRIMARY KEY,
            asset_id TEXT UNIQUE NOT NULL,
            display_name TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'ACTIVE',
            secret_version INTEGER NOT NULL DEFAULT 1,
            enrolled_at TEXT NOT NULL,
            last_seen TEXT
        );
        CREATE TABLE IF NOT EXISTS agent_enrollment_tokens (
            token_hash TEXT PRIMARY KEY,
            created_by TEXT NOT NULL,
            asset_hint TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            used_at TEXT
        );
        CREATE TABLE IF NOT EXISTS agent_nonces (
            agent_id TEXT NOT NULL,
            nonce TEXT NOT NULL,
            seen_at TEXT NOT NULL,
            PRIMARY KEY(agent_id,nonce)
        );
        CREATE TABLE IF NOT EXISTS command_approvals (
            command_id TEXT NOT NULL,
            principal_id TEXT NOT NULL,
            decision TEXT NOT NULL,
            created_at TEXT NOT NULL,
            PRIMARY KEY(command_id,principal_id)
        );
        CREATE TABLE IF NOT EXISTS service_dependencies (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            service_id TEXT NOT NULL,
            depends_on_service_id TEXT NOT NULL,
            dependency_type TEXT NOT NULL DEFAULT 'HARD',
            UNIQUE(service_id,depends_on_service_id)
        );
        CREATE TABLE IF NOT EXISTS incident_alerts (
            incident_id TEXT NOT NULL,
            alert_id TEXT NOT NULL,
            PRIMARY KEY(incident_id,alert_id)
        );
        CREATE TABLE IF NOT EXISTS incident_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_id TEXT NOT NULL,
            event_type TEXT NOT NULL,
            message TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS incident_responders (
            incident_id TEXT NOT NULL,
            principal_id TEXT NOT NULL,
            responder_role TEXT NOT NULL DEFAULT 'RESPONDER',
            status TEXT NOT NULL DEFAULT 'ACTIVE',
            joined_at TEXT NOT NULL,
            PRIMARY KEY(incident_id,principal_id)
        );
        CREATE TABLE IF NOT EXISTS incident_tasks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            task_id TEXT UNIQUE NOT NULL,
            incident_id TEXT NOT NULL,
            title TEXT NOT NULL,
            priority TEXT NOT NULL DEFAULT 'NORMAL',
            status TEXT NOT NULL DEFAULT 'OPEN',
            assigned_to TEXT NOT NULL DEFAULT '',
            due_at TEXT,
            created_at TEXT NOT NULL,
            completed_at TEXT
        );
        CREATE TABLE IF NOT EXISTS incident_evidence (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            evidence_id TEXT UNIQUE NOT NULL,
            incident_id TEXT NOT NULL,
            evidence_type TEXT NOT NULL DEFAULT 'NOTE',
            title TEXT NOT NULL,
            detail TEXT NOT NULL DEFAULT '',
            source_ref TEXT NOT NULL DEFAULT '',
            created_by TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS identity_groups (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            group_id TEXT UNIQUE NOT NULL,
            name TEXT NOT NULL,
            description TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'ACTIVE',
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS identity_group_members (
            group_id TEXT NOT NULL,
            principal_id TEXT NOT NULL,
            PRIMARY KEY(group_id,principal_id)
        );
        CREATE TABLE IF NOT EXISTS identity_group_roles (
            group_id TEXT NOT NULL,
            role_id TEXT NOT NULL,
            PRIMARY KEY(group_id,role_id)
        );
        CREATE TABLE IF NOT EXISTS identity_clients (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            client_id TEXT UNIQUE NOT NULL,
            name TEXT NOT NULL,
            client_type TEXT NOT NULL DEFAULT 'CONFIDENTIAL',
            status TEXT NOT NULL DEFAULT 'ACTIVE',
            scopes_json TEXT NOT NULL DEFAULT '[]',
            redirect_uris_json TEXT NOT NULL DEFAULT '[]',
            secret_version INTEGER NOT NULL DEFAULT 1,
            project_id TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            last_seen TEXT
        );
        CREATE TABLE IF NOT EXISTS trusted_devices (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_id TEXT UNIQUE NOT NULL,
            principal_id TEXT NOT NULL,
            device_name TEXT NOT NULL,
            fingerprint TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'TRUSTED',
            enrolled_at TEXT NOT NULL,
            last_seen TEXT
        );
        CREATE TABLE IF NOT EXISTS identity_scopes (
            scope TEXT PRIMARY KEY,
            display_name TEXT NOT NULL,
            description TEXT NOT NULL DEFAULT '',
            risk TEXT NOT NULL DEFAULT 'LOW'
        );
        CREATE TABLE IF NOT EXISTS oauth_authorization_codes (
            code_hash TEXT PRIMARY KEY, principal_id TEXT NOT NULL, client_id TEXT NOT NULL, redirect_uri TEXT NOT NULL, scopes_json TEXT NOT NULL, code_challenge TEXT NOT NULL DEFAULT '', code_challenge_method TEXT NOT NULL DEFAULT 'S256', nonce TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, expires_at TEXT NOT NULL, used_at TEXT
        );
        CREATE TABLE IF NOT EXISTS oauth_refresh_tokens (
            token_hash TEXT PRIMARY KEY, principal_id TEXT NOT NULL, client_id TEXT NOT NULL, scopes_json TEXT NOT NULL, created_at TEXT NOT NULL, expires_at TEXT NOT NULL, revoked_at TEXT
        );
        CREATE TABLE IF NOT EXISTS oauth_revoked_access_tokens (
            jti TEXT PRIMARY KEY, client_id TEXT NOT NULL, revoked_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS oauth_device_codes (
            device_code_hash TEXT PRIMARY KEY, user_code TEXT UNIQUE NOT NULL, client_id TEXT NOT NULL, scopes_json TEXT NOT NULL, principal_id TEXT, status TEXT NOT NULL DEFAULT 'PENDING', created_at TEXT NOT NULL, expires_at TEXT NOT NULL, approved_at TEXT
        );
        CREATE TABLE IF NOT EXISTS webauthn_credentials (
            credential_id TEXT PRIMARY KEY, principal_id TEXT NOT NULL, display_name TEXT NOT NULL DEFAULT 'Passkey', public_key TEXT NOT NULL DEFAULT '', sign_count INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL, last_used TEXT, status TEXT NOT NULL DEFAULT 'PENDING'
        );

        CREATE TABLE IF NOT EXISTS integrations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            integration_id TEXT UNIQUE NOT NULL,
            project_id TEXT NOT NULL,
            name TEXT NOT NULL,
            kind TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'AWAITING_LINK',
            health INTEGER NOT NULL DEFAULT 0,
            version TEXT NOT NULL DEFAULT '',
            endpoint TEXT NOT NULL DEFAULT '',
            capabilities_json TEXT NOT NULL DEFAULT '[]',
            secret_version INTEGER NOT NULL DEFAULT 1,
            last_seen TEXT,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS integration_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id TEXT UNIQUE NOT NULL,
            integration_id TEXT NOT NULL,
            event_type TEXT NOT NULL,
            severity TEXT NOT NULL DEFAULT 'INFO',
            topic TEXT NOT NULL DEFAULT 'general',
            latency_ms INTEGER NOT NULL DEFAULT 0,
            payload_json TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS integration_routes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            route_id TEXT UNIQUE NOT NULL,
            from_integration TEXT NOT NULL,
            to_integration TEXT NOT NULL,
            topic TEXT NOT NULL,
            direction TEXT NOT NULL DEFAULT 'EVENT',
            status TEXT NOT NULL DEFAULT 'STANDBY',
            event_count INTEGER NOT NULL DEFAULT 0,
            avg_latency_ms REAL NOT NULL DEFAULT 0,
            last_event_at TEXT,
            UNIQUE(from_integration,to_integration,topic)
        );
        CREATE TABLE IF NOT EXISTS integration_nonces (
            integration_id TEXT NOT NULL,
            nonce TEXT NOT NULL,
            seen_at TEXT NOT NULL,
            PRIMARY KEY(integration_id,nonce)
        );
        CREATE TABLE IF NOT EXISTS workflow_definitions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            workflow_id TEXT UNIQUE NOT NULL,
            name TEXT NOT NULL,
            description TEXT NOT NULL DEFAULT '',
            trigger_type TEXT NOT NULL DEFAULT 'MANUAL',
            trigger_filter_json TEXT NOT NULL DEFAULT '{}',
            enabled INTEGER NOT NULL DEFAULT 1,
            auto_execute INTEGER NOT NULL DEFAULT 0,
            required_clearance INTEGER NOT NULL DEFAULT 2,
            risk TEXT NOT NULL DEFAULT 'CONTROLLED',
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS workflow_steps (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            step_id TEXT UNIQUE NOT NULL,
            workflow_id TEXT NOT NULL,
            step_order INTEGER NOT NULL,
            name TEXT NOT NULL,
            action_type TEXT NOT NULL,
            config_json TEXT NOT NULL DEFAULT '{}',
            required_clearance INTEGER NOT NULL DEFAULT 1,
            approval_required INTEGER NOT NULL DEFAULT 0,
            timeout_seconds INTEGER NOT NULL DEFAULT 120,
            on_failure TEXT NOT NULL DEFAULT 'FAIL',
            UNIQUE(workflow_id,step_order)
        );
        CREATE TABLE IF NOT EXISTS workflow_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id TEXT UNIQUE NOT NULL,
            workflow_id TEXT NOT NULL,
            trigger_type TEXT NOT NULL,
            trigger_ref TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'RUNNING',
            started_by TEXT NOT NULL,
            current_step INTEGER NOT NULL DEFAULT 1,
            context_json TEXT NOT NULL DEFAULT '{}',
            result_json TEXT NOT NULL DEFAULT '{}',
            started_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            completed_at TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_workflow_runs_status ON workflow_runs(status,id DESC);
        CREATE TABLE IF NOT EXISTS workflow_step_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id TEXT NOT NULL,
            step_id TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'PENDING',
            output_json TEXT NOT NULL DEFAULT '{}',
            error_text TEXT NOT NULL DEFAULT '',
            started_at TEXT,
            completed_at TEXT,
            UNIQUE(run_id,step_id)
        );
        CREATE TABLE IF NOT EXISTS workflow_approvals (
            run_id TEXT NOT NULL,
            step_id TEXT NOT NULL,
            principal_id TEXT NOT NULL,
            decision TEXT NOT NULL,
            created_at TEXT NOT NULL,
            PRIMARY KEY(run_id,step_id,principal_id)
        );
        CREATE TABLE IF NOT EXISTS workflow_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id TEXT UNIQUE NOT NULL,
            run_id TEXT NOT NULL,
            event_type TEXT NOT NULL,
            message TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_workflow_events_run ON workflow_events(run_id,id DESC);
        """
    )
    def ensure_column(table: str, column: str, ddl: str) -> None:
        names = {r[1] for r in cur.execute(f"PRAGMA table_info({table})")}
        if column not in names:
            cur.execute(f"ALTER TABLE {table} ADD COLUMN {ddl}")
    ensure_column("alerts", "incident_id", "incident_id TEXT")
    ensure_column("alerts", "asset_id", "asset_id TEXT")
    ensure_column("incidents", "summary", "summary TEXT NOT NULL DEFAULT ''")
    ensure_column("incidents", "impact", "impact TEXT NOT NULL DEFAULT ''")
    ensure_column("incidents", "resolved_at", "resolved_at TEXT")
    ensure_column("incidents", "priority", "priority TEXT NOT NULL DEFAULT 'P1'")
    ensure_column("incidents", "owner_team", "owner_team TEXT NOT NULL DEFAULT 'DPN Operations'")
    ensure_column("incidents", "root_cause", "root_cause TEXT NOT NULL DEFAULT ''")
    ensure_column("incidents", "resolution", "resolution TEXT NOT NULL DEFAULT ''")
    ensure_column("incidents", "updated_at", "updated_at TEXT")
    ensure_column("principals", "email", "email TEXT NOT NULL DEFAULT ''")
    ensure_column("principals", "title", "title TEXT NOT NULL DEFAULT ''")
    ensure_column("principals", "department", "department TEXT NOT NULL DEFAULT ''")
    ensure_column("principals", "must_change_password", "must_change_password INTEGER NOT NULL DEFAULT 0")
    ensure_column("credentials", "mfa_pending_secret", "mfa_pending_secret TEXT NOT NULL DEFAULT ''")
    ensure_column("principals", "updated_at", "updated_at TEXT")
    ensure_column("commands", "required_clearance", "required_clearance INTEGER NOT NULL DEFAULT 1")
    ensure_column("commands", "approval_required", "approval_required INTEGER NOT NULL DEFAULT 0")
    ensure_column("commands", "approval_count", "approval_count INTEGER NOT NULL DEFAULT 0")
    ensure_column("commands", "signature", "signature TEXT NOT NULL DEFAULT ''")
    ensure_column("commands", "expires_at", "expires_at TEXT")
    ensure_column("commands", "risk", "risk TEXT NOT NULL DEFAULT 'SAFE'")
    ensure_column("commands", "approved_at", "approved_at TEXT")
    ensure_column("commands", "claimed_at", "claimed_at TEXT")
    ensure_column("integrations", "telemetry_json", "telemetry_json TEXT NOT NULL DEFAULT '{}'")
    fresh_catalog = cur.execute("SELECT COUNT(*) FROM projects").fetchone()[0] == 0
    if cur.execute("SELECT COUNT(*) FROM projects").fetchone()[0] == 0:
        projects = [
            ("DPN-PROJ-0001", "DPN Operational Control", "Control Plane", "ONLINE", 100, VERSION, "DPN Technology", "Production", "Central operational command, observability, identity and zero-trust orchestration platform."),
            ("DPN-PROJ-0002", "DPN ECS", "Infrastructure", "ONLINE", 99, "3.4.1", "DPN Technology", "Production", "Endpoint and infrastructure control system."),
            ("DPN-PROJ-0003", "DPN WatchTower", "Observability", "ONLINE", 100, "2.2.0", "DPN Technology", "Production", "Monitoring and intelligent alerting layer."),
            ("DPN-PROJ-0004", "Death the Developer", "Development", "DEGRADED", 87, "0.10.2", "DPN Technology", "Development", "Local autonomous coding and repository agent."),
            ("DPN-PROJ-0005", "DPN Aqua Labs", "Operations", "ONLINE", 100, "1.9.0", "DPN Technology", "Production", "Retail, POS, inventory and store operations ecosystem."),
            ("DPN-PROJ-0006", "DPN Workforce", "Operations", "OFFLINE", 0, "0.8.3", "DPN Technology", "Maintenance", "Workforce, scheduling and payroll operations."),
        ]
        cur.executemany("INSERT INTO projects(project_id,name,category,status,health,version,owner,environment,description) VALUES(?,?,?,?,?,?,?,?,?)", projects)
        services = [
            ("svc-oc-api", "DPN-PROJ-0001", "Operational API", socket.gethostname(), "ONLINE", 100, 4, utcnow()),
            ("svc-ecs-core", "DPN-PROJ-0002", "ECS Core", "DPN-118", "ONLINE", 99, 18, utcnow()),
            ("svc-watchtower", "DPN-PROJ-0003", "WatchTower Collector", "DPN-120", "ONLINE", 100, 21, utcnow()),
            ("svc-dtd-agent", "DPN-PROJ-0004", "DTD Agent Runtime", "DEV-01", "DEGRADED", 87, 320, utcnow()),
            ("svc-aqua-pos", "DPN-PROJ-0005", "Aqua POS Hub", "AQUA-HUB-01", "ONLINE", 100, 28, utcnow()),
            ("svc-workforce", "DPN-PROJ-0006", "Workforce API", "DPN-201", "OFFLINE", 0, 0, utcnow()),
        ]
        cur.executemany("INSERT INTO services(service_id,project_id,name,host,status,health,latency,last_heartbeat) VALUES(?,?,?,?,?,?,?,?)", services)
        # A registered application is not a connected application. Never seed
        # fabricated telemetry, failures, or active incidents on a fresh server.
        cur.execute("UPDATE services SET status='AWAITING_LINK',health=0,latency=0,last_heartbeat='' WHERE service_id<>'svc-oc-api'")
        cur.execute("UPDATE projects SET status='AWAITING_LINK',health=0 WHERE project_id<>'DPN-PROJ-0001'")
        events = [
            ("system", "Operational Control", f"DPN Operational Control v{VERSION} initialized", utcnow()),
            ("security", "Identity", "Executive control channel armed", utcnow()),
        ]
        cur.executemany("INSERT INTO events(event_type,source,message,created_at) VALUES(?,?,?,?)", events)
    if cur.execute("SELECT COUNT(*) FROM alert_rules").fetchone()[0] == 0:
        rules = [
            ("RULE-CPU-CRIT", "CPU saturation", "cpu", ">=", 92, "CRITICAL", 1, "*", "Alert when CPU utilization reaches critical saturation."),
            ("RULE-MEM-HIGH", "Memory pressure", "memory", ">=", 88, "HIGH", 1, "*", "Alert when memory utilization is sustained at a high level."),
            ("RULE-DISK-HIGH", "Disk capacity pressure", "disk", ">=", 90, "HIGH", 1, "*", "Alert when the primary disk crosses the capacity threshold."),
        ]
        cur.executemany("INSERT INTO alert_rules(rule_id,name,metric,operator,threshold,severity,enabled,scope,description) VALUES(?,?,?,?,?,?,?,?,?)", rules)
    if cur.execute("SELECT COUNT(*) FROM roles").fetchone()[0] == 0:
        cur.executemany("INSERT INTO roles(role_id,name,clearance,permissions_json) VALUES(?,?,?,?)", [
            ("ROLE-EXEC", "Executive Controller", 4, json.dumps(["*","commands.approve","commands.privileged","incidents.command","identity.admin","security.admin","projects.manage","services.manage","agents.enroll","notifications.manage","integrations.manage","automation.manage","automation.run","automation.approve"])),
            ("ROLE-OPS", "Operations Administrator", 3, json.dumps(["assets.read","alerts.manage","incidents.manage","maintenance.manage","commands.safe","commands.approve","projects.manage","services.manage","agents.enroll","notifications.manage","integrations.manage","automation.manage","automation.run","automation.approve"])),
            ("ROLE-ANALYST", "Operations Analyst", 2, json.dumps(["assets.read","alerts.read","incidents.read","events.read","commands.safe","automation.run","automation.approve"])),
            ("ROLE-OBSERVER", "Read Only Observer", 1, json.dumps(["assets.read","alerts.read","incidents.read"])),
        ])
        cur.execute("INSERT INTO principals(principal_id,display_name,principal_type,status,created_at) VALUES(?,?,?,?,?)", ("USR-EXEC-01","DPN Executive Console","USER","ACTIVE",utcnow()))
        cur.execute("INSERT INTO principal_roles(principal_id,role_id) VALUES(?,?)", ("USR-EXEC-01","ROLE-EXEC"))
    # v0.11.0 Unified DPN Identity directory seeds.
    identity_groups = [
        ("GRP-EXEC","DPN Executive Command","Level 4 executive identities and command approvers.","ACTIVE",utcnow()),
        ("GRP-OPS","DPN Operations","Control Server, NOC/SOC, incident and infrastructure operators.","ACTIVE",utcnow()),
        ("GRP-DEV","DPN Engineering","Developers and application maintainers.","ACTIVE",utcnow()),
    ]
    if cur.execute("SELECT COUNT(*) FROM identity_groups").fetchone()[0] == 0:
        cur.executemany("INSERT INTO identity_groups(group_id,name,description,status,created_at) VALUES(?,?,?,?,?)", identity_groups)
        cur.execute("INSERT INTO identity_group_roles(group_id,role_id) VALUES('GRP-EXEC','ROLE-EXEC')")
        cur.execute("INSERT INTO identity_group_roles(group_id,role_id) VALUES('GRP-OPS','ROLE-OPS')")
        cur.execute("INSERT INTO identity_group_roles(group_id,role_id) VALUES('GRP-DEV','ROLE-ANALYST')")
        cur.execute("INSERT INTO identity_group_members(group_id,principal_id) VALUES('GRP-EXEC','USR-EXEC-01')")
    identity_clients = [
        ("CLIENT-ECS","DPN ECS","CONFIDENTIAL","ACTIVE",json.dumps(["identity.read","telemetry.write","commands.receive"]),"[]",1,"DPN-PROJ-0002",utcnow()),
        ("CLIENT-WATCHTOWER","DPN WatchTower","CONFIDENTIAL","ACTIVE",json.dumps(["identity.read","events.write","alerts.write"]),"[]",1,"DPN-PROJ-0003",utcnow()),
        ("CLIENT-DTD","Death the Developer","CONFIDENTIAL","ACTIVE",json.dumps(["identity.read","projects.read","events.write"]),"[]",1,"DPN-PROJ-0004",utcnow()),
        ("CLIENT-AQUA","DPN Aqua Labs","CONFIDENTIAL","ACTIVE",json.dumps(["identity.read","events.write"]),"[]",1,"DPN-PROJ-0005",utcnow()),
        ("CLIENT-WORKFORCE","DPN Workforce","CONFIDENTIAL","ACTIVE",json.dumps(["identity.read","workforce.read"]),"[]",1,"DPN-PROJ-0006",utcnow()),
        ("CLIENT-AI","DPN AI","CONFIDENTIAL","ACTIVE",json.dumps(["identity.read","operations.read","insights.write"]),"[]",1,"DPN-PROJ-0007",utcnow()),
    ]
    cur.executemany("INSERT OR IGNORE INTO identity_clients(client_id,name,client_type,status,scopes_json,redirect_uris_json,secret_version,project_id,created_at) VALUES(?,?,?,?,?,?,?,?,?)", identity_clients)

    if cur.execute("SELECT COUNT(*) FROM notification_routes").fetchone()[0] == 0:
        cur.executemany("INSERT INTO notification_routes(route_id,name,channel,minimum_severity,enabled,config_json,created_at) VALUES(?,?,?,?,?,?,?)", [
            ("ROUTE-DESKTOP","Control Server Desktop","DESKTOP","WARNING",1,"{}",utcnow()),
            ("ROUTE-WEBHOOK","Operations Webhook","WEBHOOK","CRITICAL",0,json.dumps({"url":""}),utcnow()),
        ])
    if fresh_catalog:
        cur.executemany("INSERT OR IGNORE INTO service_dependencies(service_id,depends_on_service_id,dependency_type) VALUES(?,?,?)", [
            ("svc-watchtower","svc-ecs-core","HARD"),
            ("svc-dtd-agent","svc-ecs-core","SOFT"),
            ("svc-aqua-pos","svc-ecs-core","SOFT"),
            ("svc-workforce","svc-ecs-core","SOFT"),
        ])

    # v0.11.0 Integration Fabric: first-class DPN application identities.
    cur.execute("INSERT OR IGNORE INTO projects(project_id,name,category,status,health,version,owner,environment,description) VALUES(?,?,?,?,?,?,?,?,?)",
        ("DPN-PROJ-0007","DPN AI","Artificial Intelligence","AWAITING_LINK",0,"10.x","DPN Technology","Development","DPN artificial intelligence platform and future Operations AI reasoning provider."))
    integration_profiles = [
        ("INT-ECS","DPN-PROJ-0002","DPN ECS","INFRASTRUCTURE","AWAITING_LINK",0,"3.4.1","",json.dumps(["telemetry","commands","assets","events"]),1,utcnow()),
        ("INT-WATCHTOWER","DPN-PROJ-0003","DPN WatchTower","OBSERVABILITY","AWAITING_LINK",0,"2.2.0","",json.dumps(["alerts","anomalies","correlation","events"]),1,utcnow()),
        ("INT-DTD","DPN-PROJ-0004","Death the Developer","DEVELOPMENT","AWAITING_LINK",0,"0.10.2","",json.dumps(["builds","repositories","deployments","events"]),1,utcnow()),
        ("INT-AQUA","DPN-PROJ-0005","DPN Aqua Labs","OPERATIONS","AWAITING_LINK",0,"1.9.0","",json.dumps(["pos","inventory","store-health","events"]),1,utcnow()),
        ("INT-WORKFORCE","DPN-PROJ-0006","DPN Workforce","WORKFORCE","AWAITING_LINK",0,"0.8.3","",json.dumps(["staffing","timeclock","scheduling","events"]),1,utcnow()),
        ("INT-AI","DPN-PROJ-0007","DPN AI","AI","AWAITING_LINK",0,"10.x","",json.dumps(["reasoning","summaries","recommendations","events"]),1,utcnow()),
    ]
    cur.executemany("INSERT OR IGNORE INTO integrations(integration_id,project_id,name,kind,status,health,version,endpoint,capabilities_json,secret_version,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)", integration_profiles)
    integration_routes = [
        ("BUS-ECS-WT","INT-ECS","INT-WATCHTOWER","infrastructure.telemetry","EVENT","STANDBY"),
        ("BUS-WT-OC","INT-WATCHTOWER","DPN-OC","operations.alerts","EVENT","STANDBY"),
        ("BUS-DTD-OC","INT-DTD","DPN-OC","development.activity","EVENT","STANDBY"),
        ("BUS-AQUA-OC","INT-AQUA","DPN-OC","retail.operations","EVENT","STANDBY"),
        ("BUS-WF-OC","INT-WORKFORCE","DPN-OC","workforce.operations","EVENT","STANDBY"),
        ("BUS-OC-AI","DPN-OC","INT-AI","operations.context","CONTEXT","STANDBY"),
        ("BUS-AI-OC","INT-AI","DPN-OC","operations.insight","INSIGHT","STANDBY"),
    ]
    cur.executemany("INSERT OR IGNORE INTO integration_routes(route_id,from_integration,to_integration,topic,direction,status) VALUES(?,?,?,?,?,?)", integration_routes)

    # v0.11.0 Automation & Workflow Fabric. Workflows orchestrate existing command, incident,
    # blast-radius and audit primitives; they never bypass command authorization policy.
    workflow_defs = [
        ("WF-CRITICAL-RESPONSE","Critical Incident Autopilot","Correlate a critical alert, capture blast radius, collect safe diagnostics, annotate the War Room, and verify recovery.","ALERT",json.dumps({"severity":["CRITICAL","EMERGENCY"]}),1,1,3,"HIGH",utcnow()),
        ("WF-HOST-RECOVERY","Controlled Host Recovery","Operator-started host recovery with diagnostics, independent workflow approval, privileged service restart request, and health verification.","MANUAL","{}",1,0,3,"HIGH",utcnow()),
        ("WF-INTEGRATION-FAILURE","Integration Link Recovery","Correlate DPN Integration Fabric failures and create an audited recovery trail.","ALERT",json.dumps({"source_prefix":"INT-"}),1,1,3,"ELEVATED",utcnow()),
        ("WF-CHANGE-VALIDATION","Post-Change Validation","Run a health check after maintenance or deployment work and verify the target returns to healthy state.","MANUAL","{}",1,0,2,"CONTROLLED",utcnow()),
    ]
    cur.executemany("INSERT OR IGNORE INTO workflow_definitions(workflow_id,name,description,trigger_type,trigger_filter_json,enabled,auto_execute,required_clearance,risk,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)", workflow_defs)
    workflow_steps = [
        ("WFS-CRIT-01","WF-CRITICAL-RESPONSE",1,"Capture operational context","SNAPSHOT","{}",1,0,30,"FAIL"),
        ("WFS-CRIT-02","WF-CRITICAL-RESPONSE",2,"Calculate blast radius","BLAST_RADIUS","{}",1,0,30,"CONTINUE"),
        ("WFS-CRIT-03","WF-CRITICAL-RESPONSE",3,"Collect diagnostics","QUEUE_COMMAND",json.dumps({"action":"COLLECT_DIAGNOSTICS","target":"$asset_id","skip_if_missing":True}),2,0,180,"CONTINUE"),
        ("WFS-CRIT-04","WF-CRITICAL-RESPONSE",4,"Annotate incident","INCIDENT_NOTE",json.dumps({"message":"Automation Fabric captured diagnostics and dependency impact for this incident."}),2,0,30,"CONTINUE"),
        ("WFS-CRIT-05","WF-CRITICAL-RESPONSE",5,"Verify target health","VERIFY_HEALTH",json.dumps({"minimum_health":75,"skip_if_missing":True}),2,0,90,"CONTINUE"),
        ("WFS-REC-01","WF-HOST-RECOVERY",1,"Capture target state","SNAPSHOT","{}",1,0,30,"FAIL"),
        ("WFS-REC-02","WF-HOST-RECOVERY",2,"Map dependency impact","BLAST_RADIUS","{}",1,0,30,"CONTINUE"),
        ("WFS-REC-03","WF-HOST-RECOVERY",3,"Collect diagnostics","QUEUE_COMMAND",json.dumps({"action":"COLLECT_DIAGNOSTICS","target":"$asset_id"}),2,0,180,"FAIL"),
        ("WFS-REC-04","WF-HOST-RECOVERY",4,"Operator recovery gate","WAIT_APPROVAL",json.dumps({"approvals":1}),3,1,1800,"FAIL"),
        ("WFS-REC-05","WF-HOST-RECOVERY",5,"Restart selected service","QUEUE_COMMAND",json.dumps({"action":"RESTART_SERVICE","target":"$asset_id","parameters":{"service_name":"$service_name"}}),3,0,900,"FAIL"),
        ("WFS-REC-06","WF-HOST-RECOVERY",6,"Verify recovered health","VERIFY_HEALTH",json.dumps({"minimum_health":80}),2,0,180,"FAIL"),
        ("WFS-INT-01","WF-INTEGRATION-FAILURE",1,"Capture integration alert","SNAPSHOT","{}",1,0,30,"CONTINUE"),
        ("WFS-INT-02","WF-INTEGRATION-FAILURE",2,"Record orchestration event","EVENT",json.dumps({"message":"Integration Fabric fault correlated by Automation Fabric."}),2,0,30,"CONTINUE"),
        ("WFS-INT-03","WF-INTEGRATION-FAILURE",3,"Annotate War Room","INCIDENT_NOTE",json.dumps({"message":"Integration failure workflow correlated application-link health and opened an audited response path."}),2,0,30,"CONTINUE"),
        ("WFS-VAL-01","WF-CHANGE-VALIDATION",1,"Capture post-change state","SNAPSHOT","{}",1,0,30,"FAIL"),
        ("WFS-VAL-02","WF-CHANGE-VALIDATION",2,"Run health check","QUEUE_COMMAND",json.dumps({"action":"HEALTH_CHECK","target":"$asset_id"}),2,0,180,"FAIL"),
        ("WFS-VAL-03","WF-CHANGE-VALIDATION",3,"Verify health threshold","VERIFY_HEALTH",json.dumps({"minimum_health":85}),2,0,180,"FAIL"),
    ]
    cur.executemany("INSERT OR IGNORE INTO workflow_steps(step_id,workflow_id,step_order,name,action_type,config_json,required_clearance,approval_required,timeout_seconds,on_failure) VALUES(?,?,?,?,?,?,?,?,?,?)", workflow_steps)

    # Seed a complete incident-command example so the War Room demonstrates the data model immediately.
    if cur.execute("SELECT 1 FROM incidents WHERE incident_id='INC-2026-00421'").fetchone():
        cur.execute("UPDATE incidents SET priority=COALESCE(priority,'P1'),owner_team=COALESCE(NULLIF(owner_team,''),'DPN Operations'),summary=CASE WHEN summary='' THEN 'Processor fault investigation with potential ECS service impact.' ELSE summary END, impact=CASE WHEN impact='' THEN 'DPN ECS availability and dependent monitoring workloads may be affected.' ELSE impact END WHERE incident_id='INC-2026-00421'")
        cur.execute("INSERT OR IGNORE INTO incident_responders(incident_id,principal_id,responder_role,status,joined_at) VALUES(?,?,?,?,?)",('INC-2026-00421','USR-EXEC-01','INCIDENT_COMMANDER','ACTIVE',utcnow()))
        cur.execute("INSERT OR IGNORE INTO incident_tasks(task_id,incident_id,title,priority,status,assigned_to,created_at) VALUES(?,?,?,?,?,?,?)",('TASK-DEMO-01','INC-2026-00421','Validate DPN-119 hardware state','CRITICAL','OPEN','USR-EXEC-01',utcnow()))
        cur.execute("INSERT OR IGNORE INTO incident_tasks(task_id,incident_id,title,priority,status,assigned_to,created_at) VALUES(?,?,?,?,?,?,?)",('TASK-DEMO-02','INC-2026-00421','Confirm ECS dependency impact','HIGH','OPEN','USR-EXEC-01',utcnow()))
        cur.execute("INSERT OR IGNORE INTO incident_evidence(evidence_id,incident_id,evidence_type,title,detail,source_ref,created_by,created_at) VALUES(?,?,?,?,?,?,?,?)",('EVD-DEMO-01','INC-2026-00421','DIAGNOSTIC','Initial fault context','DIM 5 and 6 / Processor 2 fault context captured for incident command.','DPN-119','SYSTEM',utcnow()))
    for scope,display,desc,risk in [
        ("openid","OpenID","Authenticate with Unified DPN Identity","LOW"),
        ("profile","Profile","Basic operator profile claims","LOW"),
        ("email","Email","Operator email claim","LOW"),
        ("groups","Groups","DPN group memberships","MEDIUM"),
        ("clearance","Clearance","DPN clearance level and role claims","HIGH"),
        ("offline_access","Offline Access","Issue refresh tokens","HIGH"),
        ("operations.read","Operations Read","Read operational state","MEDIUM"),
        ("operations.write","Operations Write","Modify operational state through approved APIs","HIGH"),
        ("commands.request","Command Request","Request DPN command execution","HIGH"),
    ]:
        conn.execute("INSERT OR IGNORE INTO identity_scopes(scope,display_name,description,risk) VALUES(?,?,?,?)",(scope,display,desc,risk))

    # Delivery inboxes are additive to v0.12 databases and safe to create on
    # every startup.  Keep this call here as well as in the bus handlers so a
    # freshly booted server is ready to accept signed integration events.
    ensure_delivery_schema(conn)
    initialize_repository_security_schema(conn)
    control_contract_path = PACKAGE_ROOT / ".dpn" / "operational-control.json"
    if control_contract_path.exists():
        upsert_managed_repository(conn, load_control_contract(control_contract_path))
    conn.commit()
    conn.close()


def primary_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except OSError:
        return "127.0.0.1"


_last_net = {"rx": 0, "tx": 0, "t": 0.0}


def collect_local_metrics() -> dict[str, Any]:
    now = epoch()
    net = psutil.net_io_counters()
    dt = max(0.1, now - _last_net["t"]) if _last_net["t"] else 1.0
    rx_bps = max(0.0, (net.bytes_recv - _last_net["rx"]) / dt) if _last_net["t"] else 0.0
    tx_bps = max(0.0, (net.bytes_sent - _last_net["tx"]) / dt) if _last_net["t"] else 0.0
    _last_net.update({"rx": net.bytes_recv, "tx": net.bytes_sent, "t": now})
    root = Path(os.getenv("SystemDrive", "C:") + "\\") if platform.system() == "Windows" else Path("/")
    try:
        disk = psutil.disk_usage(str(root)).percent
    except Exception:
        disk = 0.0
    return {
        "asset_id": "DPN-CONTROL-SERVER",
        "hostname": socket.gethostname(),
        "asset_type": "CONTROL_SERVER",
        "os_name": platform.system(),
        "os_version": platform.version(),
        "ip_address": primary_ip(),
        "status": "ONLINE",
        "health": 100,
        "cpu": round(psutil.cpu_percent(interval=None), 1),
        "memory": round(psutil.virtual_memory().percent, 1),
        "disk": round(float(disk), 1),
        "network_rx_bps": round(rx_bps, 1),
        "network_tx_bps": round(tx_bps, 1),
        "uptime_seconds": int(now - psutil.boot_time()),
        "agent_version": f"embedded-{VERSION}",
        "last_seen": utcnow(),
        "metadata": {
            "cpu_count": psutil.cpu_count(logical=True) or 0,
            "memory_total": psutil.virtual_memory().total,
            "platform": platform.platform(),
            "python": platform.python_version(),
        },
    }


def upsert_asset(conn: sqlite3.Connection, payload: dict[str, Any]) -> None:
    conn.execute(
        """
        INSERT INTO assets(asset_id,hostname,asset_type,os_name,os_version,ip_address,status,health,cpu,memory,disk,network_rx_bps,network_tx_bps,uptime_seconds,agent_version,last_seen,metadata_json)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        ON CONFLICT(asset_id) DO UPDATE SET
          hostname=excluded.hostname,asset_type=excluded.asset_type,os_name=excluded.os_name,os_version=excluded.os_version,
          ip_address=excluded.ip_address,status=excluded.status,health=excluded.health,cpu=excluded.cpu,memory=excluded.memory,
          disk=excluded.disk,network_rx_bps=excluded.network_rx_bps,network_tx_bps=excluded.network_tx_bps,
          uptime_seconds=excluded.uptime_seconds,agent_version=excluded.agent_version,last_seen=excluded.last_seen,metadata_json=excluded.metadata_json
        """,
        (
            payload["asset_id"], payload["hostname"], payload.get("asset_type", "WINDOWS_HOST"), payload.get("os_name", "Unknown"),
            payload.get("os_version", ""), payload.get("ip_address", ""), payload.get("status", "ONLINE"), int(payload.get("health", 100)),
            float(payload.get("cpu", 0)), float(payload.get("memory", 0)), float(payload.get("disk", 0)), float(payload.get("network_rx_bps", 0)),
            float(payload.get("network_tx_bps", 0)), int(payload.get("uptime_seconds", 0)), payload.get("agent_version", "unknown"), payload.get("last_seen", utcnow()),
            json.dumps(payload.get("metadata", {}), separators=(",", ":")),
        ),
    )
    conn.execute(
        "INSERT INTO telemetry_samples(asset_id,cpu,memory,disk,network_rx_bps,network_tx_bps,latency,created_at) VALUES(?,?,?,?,?,?,?,?)",
        (payload["asset_id"], float(payload.get("cpu", 0)), float(payload.get("memory", 0)), float(payload.get("disk", 0)), float(payload.get("network_rx_bps", 0)), float(payload.get("network_tx_bps", 0)), float(payload.get("latency", 0)), payload.get("last_seen", utcnow())),
    )


def compare(value: float, op: str, threshold: float) -> bool:
    return {">=": value >= threshold, ">": value > threshold, "<=": value <= threshold, "<": value < threshold, "==": value == threshold}.get(op, False)


SEVERITY_RANK = {"INFO": 0, "NOTICE": 1, "WARNING": 2, "HIGH": 3, "CRITICAL": 4, "EMERGENCY": 5}

def active_maintenance(conn: sqlite3.Connection, target_id: str) -> dict[str, Any] | None:
    now = utcnow()
    row = conn.execute("SELECT * FROM maintenance_windows WHERE target_id IN (?, '*') AND status IN ('SCHEDULED','ACTIVE') AND starts_at<=? AND ends_at>=? ORDER BY starts_at LIMIT 1", (target_id, now, now)).fetchone()
    if row:
        item = dict(row)
        if item["status"] != "ACTIVE":
            conn.execute("UPDATE maintenance_windows SET status='ACTIVE' WHERE maintenance_id=?", (item["maintenance_id"],))
            item["status"] = "ACTIVE"
        return item
    return None

def blast_radius(conn: sqlite3.Connection, asset_id: str | None = None, service_id: str | None = None) -> dict[str, Any]:
    seeds: list[str] = []
    asset = None
    if asset_id:
        asset = conn.execute("SELECT * FROM assets WHERE asset_id=?", (asset_id,)).fetchone()
        host_names = [asset_id]
        if asset and asset["hostname"] not in host_names:
            host_names.append(asset["hostname"])
        placeholders = ",".join("?" for _ in host_names)
        seeds.extend([r[0] for r in conn.execute(f"SELECT service_id FROM services WHERE host IN ({placeholders})", tuple(host_names))])
    if service_id:
        seeds.append(service_id)
    impacted = set(seeds)
    frontier = list(seeds)
    while frontier:
        dep = frontier.pop(0)
        for r in conn.execute("SELECT service_id FROM service_dependencies WHERE depends_on_service_id=?", (dep,)):
            if r[0] not in impacted:
                impacted.add(r[0]); frontier.append(r[0])
    services = []
    projects = set()
    hosts = set()
    for sid in impacted:
        row = conn.execute("SELECT * FROM services WHERE service_id=?", (sid,)).fetchone()
        if row:
            d=dict(row); services.append(d); projects.add(d["project_id"]); hosts.add(d["host"])
    return {"asset_id": asset_id, "seed_services": seeds, "services": services, "service_count": len(services), "projects": sorted(projects), "hosts": sorted(hosts), "impact_score": min(100, 18*len(services)+8*len(projects))}

def dispatch_notifications(conn: sqlite3.Connection, alert: dict[str, Any]) -> None:
    sev_rank = SEVERITY_RANK.get(str(alert.get("severity","INFO")).upper(), 0)
    for route in rows(conn, "SELECT * FROM notification_routes WHERE enabled=1"):
        if sev_rank < SEVERITY_RANK.get(route["minimum_severity"].upper(), 3):
            continue
        status, detail = "QUEUED", f"{route['channel']} route accepted alert"
        if route["channel"].upper() == "WEBHOOK":
            cfg = json.loads(route.get("config_json") or "{}")
            url = str(cfg.get("url") or "").strip()
            if not url:
                status, detail = "CONFIG_REQUIRED", "Webhook URL is not configured"
            else:
                try:
                    req = urllib.request.Request(url, data=json.dumps(alert).encode(), headers={"Content-Type":"application/json"}, method="POST")
                    with urllib.request.urlopen(req, timeout=3) as resp:
                        status, detail = "DELIVERED", f"HTTP {resp.status}"
                except Exception as exc:
                    status, detail = "FAILED", str(exc)[:220]
        elif route["channel"].upper() in {"EMAIL","SMS"}:
            status, detail = "CONFIG_REQUIRED", f"{route['channel']} provider credentials not configured"
        elif route["channel"].upper() == "DESKTOP":
            status, detail = "DELIVERED", "Available to connected desktop console"
        nid = f"NTF-{uuid.uuid4().hex[:10].upper()}"
        conn.execute("INSERT INTO notification_log(notification_id,route_id,alert_id,status,detail,created_at) VALUES(?,?,?,?,?,?)", (nid,route["route_id"],alert.get("alert_id"),status,detail,utcnow()))

def create_incident_for_alert(conn: sqlite3.Connection, alert: dict[str, Any]) -> str:
    if alert.get("incident_id"):
        return alert["incident_id"]
    iid = f"INC-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{uuid.uuid4().hex[:6].upper()}"
    radius = blast_radius(conn, alert.get("asset_id")) if alert.get("asset_id") else {"service_count":0,"services":[],"projects":[],"hosts":[],"impact_score":0}
    affected_names = [s["name"] for s in radius.get("services",[])][:8]
    affected = ", ".join(affected_names) or alert.get("source", "Unknown")
    summary = f"Automatically opened from {alert['alert_id']}: {alert['title']}"
    impact = f"Blast radius score {radius.get('impact_score',0)} / 100; {radius.get('service_count',0)} dependent service(s)."
    conn.execute("INSERT INTO incidents(incident_id,title,severity,status,commander,affected,started_at,summary,impact) VALUES(?,?,?,?,?,?,?,?,?)", (iid,alert["title"],alert["severity"],"ACTIVE","DPN Operations",affected,utcnow(),summary,impact))
    conn.execute("INSERT OR IGNORE INTO incident_alerts(incident_id,alert_id) VALUES(?,?)", (iid,alert["alert_id"]))
    conn.execute("INSERT INTO incident_events(incident_id,event_type,message,created_at) VALUES(?,?,?,?)", (iid,"CREATED",summary,utcnow()))
    conn.execute("UPDATE alerts SET incident_id=? WHERE alert_id=?", (iid,alert["alert_id"]))
    conn.execute("INSERT INTO events(event_type,source,message,created_at) VALUES(?,?,?,?)", ("incident",iid,f"War Room incident opened automatically for {alert['alert_id']}",utcnow()))
    return iid

def create_alert(conn: sqlite3.Connection, severity: str, title: str, source: str, detail: str, asset_id: str | None = None) -> str | None:
    if asset_id and active_maintenance(conn, asset_id):
        conn.execute("INSERT INTO events(event_type,source,message,created_at) VALUES(?,?,?,?)", ("maintenance",asset_id,f"Alert suppressed during maintenance: {title}",utcnow()))
        return None
    aid = f"ALT-{int(time.time())}-{uuid.uuid4().hex[:4].upper()}"
    conn.execute("INSERT INTO alerts(alert_id,severity,title,source,status,detail,created_at,asset_id) VALUES(?,?,?,?,?,?,?,?)", (aid,severity.upper(),title,source,"OPEN",detail,utcnow(),asset_id))
    alert = {"alert_id":aid,"severity":severity.upper(),"title":title,"source":source,"detail":detail,"asset_id":asset_id}
    if severity.upper() in {"CRITICAL","EMERGENCY"} and CONFIG.get("auto_incident_on_critical", True):
        alert["incident_id"] = create_incident_for_alert(conn, alert)
    dispatch_notifications(conn, alert)
    trigger_workflows_for_alert(conn, alert)
    return aid

def evaluate_rules(conn: sqlite3.Connection, asset: dict[str, Any]) -> None:
    for rule in rows(conn, "SELECT * FROM alert_rules WHERE enabled=1 AND (scope='*' OR scope=?)", (asset["asset_id"],)):
        metric = rule["metric"]
        value = float(asset.get(metric, 0) or 0)
        source = f"{asset['asset_id']}::{rule['rule_id']}"
        active_alert = conn.execute("SELECT * FROM alerts WHERE source=? AND status IN ('OPEN','ACKNOWLEDGED') ORDER BY id DESC LIMIT 1", (source,)).fetchone()
        if not compare(value, rule["operator"], float(rule["threshold"])):
            if active_alert:
                conn.execute("UPDATE alerts SET status='RESOLVED',acknowledged_at=COALESCE(acknowledged_at,?) WHERE alert_id=?", (utcnow(), active_alert["alert_id"]))
            continue
        if active_alert:
            continue
        detail = f"{rule['name']}: {metric.upper()} measured {value:.1f}; threshold {rule['operator']} {float(rule['threshold']):.1f}."
        aid = create_alert(conn, rule["severity"], rule["name"], source, detail, asset["asset_id"])
        if aid:
            conn.execute("INSERT INTO events(event_type,source,message,created_at) VALUES(?,?,?,?)", ("alert", asset["asset_id"], f"{rule['severity']} rule fired: {rule['name']}", utcnow()))



WORKFLOW_TERMINAL = {"COMPLETED","FAILED","CANCELLED","REJECTED"}
WORKFLOW_ACTIVE = {"RUNNING","WAITING_COMMAND","WAITING_APPROVAL","VERIFYING","BLOCKED"}
WORKFLOW_COMMAND_CANCELLABLE = {"QUEUED", "PENDING_APPROVAL", "APPROVED_BLOCKED"}


def workflow_event(conn: sqlite3.Connection, run_id: str, event_type: str, message: str) -> None:
    conn.execute("INSERT INTO workflow_events(event_id,run_id,event_type,message,created_at) VALUES(?,?,?,?,?)",(f"WEV-{uuid.uuid4().hex[:12].upper()}",run_id,event_type.upper(),message[:1200],utcnow()))
    conn.execute("INSERT INTO events(event_type,source,message,created_at) VALUES(?,?,?,?)",("automation",run_id,message[:500],utcnow()))


def _workflow_context(run: dict[str, Any]) -> dict[str, Any]:
    try: return json.loads(run.get("context_json") or "{}")
    except Exception: return {}


def _workflow_config(step: dict[str, Any]) -> dict[str, Any]:
    try: return json.loads(step.get("config_json") or "{}")
    except Exception: return {}


def _cancel_workflow_commands(conn: sqlite3.Connection, run_id: str) -> list[str]:
    """Revoke only commands which an agent has not atomically claimed."""
    cancelled=[]
    for step_run in rows(conn,"SELECT output_json FROM workflow_step_runs WHERE run_id=?",(run_id,)):
        try: cid=json.loads(step_run["output_json"] or "{}").get("command_id")
        except (TypeError,ValueError): cid=None
        if cid and conn.execute("UPDATE commands SET status='CANCELLED',completed_at=? WHERE command_id=? AND status IN ('QUEUED','PENDING_APPROVAL','APPROVED_BLOCKED')",(utcnow(),cid)).rowcount:
            cancelled.append(cid)
    return cancelled


def _resolve_workflow_value(value: Any, context: dict[str, Any]) -> Any:
    if isinstance(value,str) and value.startswith("$"):
        return context.get(value[1:])
    if isinstance(value,dict): return {k:_resolve_workflow_value(v,context) for k,v in value.items()}
    if isinstance(value,list): return [_resolve_workflow_value(v,context) for v in value]
    return value


def workflow_matches_alert(defn: dict[str, Any], alert: dict[str, Any]) -> bool:
    if defn.get("trigger_type") != "ALERT": return False
    try: flt=json.loads(defn.get("trigger_filter_json") or "{}")
    except Exception: flt={}
    sev=[str(x).upper() for x in flt.get("severity",[])]
    if sev and str(alert.get("severity","")).upper() not in sev: return False
    prefix=str(flt.get("source_prefix") or "")
    if prefix and not str(alert.get("source") or "").upper().startswith(prefix.upper()): return False
    contains=str(flt.get("title_contains") or "")
    if contains and contains.lower() not in str(alert.get("title") or "").lower(): return False
    return True


def start_workflow(conn: sqlite3.Connection, workflow_id: str, trigger_type: str, trigger_ref: str, context: dict[str, Any], started_by: str) -> str:
    definition=conn.execute("SELECT * FROM workflow_definitions WHERE workflow_id=? AND enabled=1",(workflow_id,)).fetchone()
    if not definition: raise ValueError("Workflow not found or disabled")
    existing=conn.execute("SELECT run_id FROM workflow_runs WHERE workflow_id=? AND trigger_ref=? AND trigger_ref<>'' AND status NOT IN ('COMPLETED','FAILED','CANCELLED','REJECTED') ORDER BY id DESC LIMIT 1",(workflow_id,trigger_ref)).fetchone()
    if existing: return existing["run_id"]
    active=conn.execute("SELECT COUNT(*) FROM workflow_runs WHERE status IN ('RUNNING','WAITING_COMMAND','WAITING_APPROVAL','VERIFYING','BLOCKED')").fetchone()[0]
    if active >= int(CONFIG.get("workflow_max_concurrent_runs",20)): raise ValueError("Workflow concurrency limit reached")
    rid=f"RUN-{uuid.uuid4().hex[:12].upper()}"; now=utcnow()
    conn.execute("INSERT INTO workflow_runs(run_id,workflow_id,trigger_type,trigger_ref,status,started_by,current_step,context_json,result_json,started_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",(rid,workflow_id,trigger_type.upper(),trigger_ref,"RUNNING",started_by,1,json.dumps(context),"{}",now,now))
    workflow_event(conn,rid,"STARTED",f"Workflow {workflow_id} started by {started_by} // {trigger_type.upper()} {trigger_ref}".strip())
    return rid


def trigger_workflows_for_alert(conn: sqlite3.Connection, alert: dict[str, Any]) -> list[str]:
    started=[]
    for defn in rows(conn,"SELECT * FROM workflow_definitions WHERE enabled=1 AND auto_execute=1 AND trigger_type='ALERT'"):
        if not workflow_matches_alert(defn,alert): continue
        context={"alert_id":alert.get("alert_id"),"incident_id":alert.get("incident_id"),"asset_id":alert.get("asset_id"),"severity":alert.get("severity"),"title":alert.get("title"),"source":alert.get("source"),"detail":alert.get("detail")}
        try: started.append(start_workflow(conn,defn["workflow_id"],"ALERT",str(alert.get("alert_id") or ""),context,"SYS-AUTOMATION"))
        except ValueError: pass
    return started


def _workflow_step_run(conn: sqlite3.Connection, run_id: str, step: dict[str, Any]) -> dict[str, Any]:
    row=conn.execute("SELECT * FROM workflow_step_runs WHERE run_id=? AND step_id=?",(run_id,step["step_id"])).fetchone()
    if row: return dict(row)
    conn.execute("INSERT INTO workflow_step_runs(run_id,step_id,status,started_at) VALUES(?,?,?,?)",(run_id,step["step_id"],"RUNNING",utcnow()))
    return dict(conn.execute("SELECT * FROM workflow_step_runs WHERE run_id=? AND step_id=?",(run_id,step["step_id"])).fetchone())


def _finish_workflow_step(conn: sqlite3.Connection, run: dict[str, Any], step: dict[str, Any], output: dict[str, Any] | None=None, status: str="COMPLETED", error: str="") -> None:
    if status == "FAILED":
        _cancel_workflow_commands(conn,run["run_id"])
    conn.execute("UPDATE workflow_step_runs SET status=?,output_json=?,error_text=?,completed_at=? WHERE run_id=? AND step_id=?",(status,json.dumps(output or {}),error[:1200],utcnow(),run["run_id"],step["step_id"]))
    workflow_event(conn,run["run_id"],status,f"{step['name']} // {status}" + (f" // {error}" if error else ""))
    if status in {"COMPLETED","SKIPPED"}:
        conn.execute("UPDATE workflow_runs SET status='RUNNING',current_step=current_step+1,updated_at=? WHERE run_id=?",(utcnow(),run["run_id"]))
    elif step.get("on_failure","FAIL") == "CONTINUE":
        current = conn.execute("SELECT result_json FROM workflow_runs WHERE run_id=?", (run["run_id"],)).fetchone()
        try: result=json.loads((current["result_json"] if current else run.get("result_json")) or "{}")
        except (ValueError,TypeError): result={}
        result.setdefault("warnings",[]).append({"step_id":step["step_id"],"error":error[:1200]})
        conn.execute("UPDATE workflow_runs SET result_json=? WHERE run_id=?",(json.dumps(result),run["run_id"]))
        conn.execute("UPDATE workflow_runs SET status='RUNNING',current_step=current_step+1,updated_at=? WHERE run_id=?",(utcnow(),run["run_id"]))
    else:
        conn.execute("UPDATE workflow_runs SET status='FAILED',updated_at=?,completed_at=?,result_json=? WHERE run_id=?",(utcnow(),utcnow(),json.dumps({"failed_step":step["step_id"],"error":error}),run["run_id"]))


def queue_workflow_command(conn: sqlite3.Connection, run: dict[str, Any], step: dict[str, Any], cfg: dict[str, Any], context: dict[str, Any]) -> tuple[str | None,str]:
    step_run=_workflow_step_run(conn,run["run_id"],step)
    try: out=json.loads(step_run.get("output_json") or "{}")
    except Exception: out={}
    cid=out.get("command_id")
    if cid:
        cmd=conn.execute("SELECT * FROM commands WHERE command_id=?",(cid,)).fetchone()
        return cid, (cmd["status"] if cmd else "MISSING")
    target=_resolve_workflow_value(cfg.get("target","$asset_id"),context)
    if not target:
        if cfg.get("skip_if_missing"):
            _finish_workflow_step(conn,run,step,{"reason":"target unavailable"},"SKIPPED")
            return None,"SKIPPED"
        return None,"NO_TARGET"
    if not conn.execute("SELECT 1 FROM assets WHERE asset_id=?",(target,)).fetchone():
        if cfg.get("skip_if_missing"):
            _finish_workflow_step(conn,run,step,{"reason":"asset unavailable","target":target},"SKIPPED")
            return None,"SKIPPED"
        return None,"NO_TARGET"
    action=str(cfg.get("action") or "HEALTH_CHECK").upper(); policy=command_policy(action)
    params=_resolve_workflow_value(cfg.get("parameters",{}),context)
    cid=f"CMD-{uuid.uuid4().hex[:10].upper()}"; status="QUEUED" if int(policy["approvals"])==0 else "PENDING_APPROVAL"; expires=(datetime.now(timezone.utc)+timedelta(minutes=15)).isoformat()
    conn.execute("INSERT INTO commands(command_id,asset_id,action,status,requested_by,parameters_json,created_at,required_clearance,approval_required,approval_count,expires_at,risk) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",(cid,target,action,status,"SYS-AUTOMATION",json.dumps(params,sort_keys=True,separators=(",",":")),utcnow(),int(policy["clearance"]),int(policy["approvals"]),0,expires,policy["risk"]))
    if status=="QUEUED": finalize_command_signature(conn,cid)
    out={"command_id":cid,"action":action,"asset_id":target,"command_status":status}
    conn.execute("UPDATE workflow_step_runs SET status='WAITING_COMMAND',output_json=? WHERE run_id=? AND step_id=?",(json.dumps(out),run["run_id"],step["step_id"]))
    workflow_event(conn,run["run_id"],"COMMAND",f"{action} queued for {target} as {cid} // {status}")
    return cid,status


def process_workflow_runs(conn: sqlite3.Connection) -> None:
    if not CONFIG.get("workflow_engine_enabled",True): return
    runs=rows(conn,"SELECT * FROM workflow_runs WHERE status IN ('RUNNING','WAITING_COMMAND','WAITING_APPROVAL','VERIFYING','BLOCKED') ORDER BY id LIMIT ?",(int(CONFIG.get("workflow_max_concurrent_runs",20)),))
    for run in runs:
        step_row=conn.execute("SELECT * FROM workflow_steps WHERE workflow_id=? AND step_order=?",(run["workflow_id"],int(run["current_step"]))).fetchone()
        if not step_row:
            try: result=json.loads(run.get("result_json") or "{}")
            except (ValueError,TypeError): result={}
            result["message"]="Workflow completed"
            conn.execute("UPDATE workflow_runs SET status='COMPLETED',updated_at=?,completed_at=?,result_json=? WHERE run_id=?",(utcnow(),utcnow(),json.dumps(result),run["run_id"]))
            workflow_event(conn,run["run_id"],"COMPLETED",f"Workflow {run['workflow_id']} completed")
            continue
        step=dict(step_row); cfg=_workflow_config(step); context=_workflow_context(run); step_run=_workflow_step_run(conn,run["run_id"],step); action=step["action_type"].upper()
        try:
            started=step_run.get("started_at") or utcnow(); started_dt=datetime.fromisoformat(str(started).replace("Z","+00:00"));
            if started_dt.tzinfo is None: started_dt=started_dt.replace(tzinfo=timezone.utc)
            if (datetime.now(timezone.utc)-started_dt).total_seconds()>int(step.get("timeout_seconds") or 120) and step_run.get("status") not in {"COMPLETED","SKIPPED"}:
                _finish_workflow_step(conn,run,step,{},"FAILED","Step timeout exceeded"); continue
            if action=="SNAPSHOT":
                output={"context":context}
                if context.get("asset_id"):
                    ar=conn.execute("SELECT * FROM assets WHERE asset_id=?",(context["asset_id"],)).fetchone(); output["asset"]=dict(ar) if ar else None
                _finish_workflow_step(conn,run,step,output); continue
            if action=="BLAST_RADIUS":
                aid=context.get("asset_id")
                if not aid: _finish_workflow_step(conn,run,step,{"reason":"no asset mapped"},"SKIPPED"); continue
                _finish_workflow_step(conn,run,step,blast_radius(conn,aid)); continue
            if action=="EVENT":
                msg=str(_resolve_workflow_value(cfg.get("message","Automation step executed"),context)); workflow_event(conn,run["run_id"],"ORCHESTRATION",msg); _finish_workflow_step(conn,run,step,{"message":msg}); continue
            if action=="INCIDENT_NOTE":
                iid=context.get("incident_id"); msg=str(_resolve_workflow_value(cfg.get("message","Automation Fabric update"),context))
                if iid and conn.execute("SELECT 1 FROM incidents WHERE incident_id=?",(iid,)).fetchone(): conn.execute("INSERT INTO incident_events(incident_id,event_type,message,created_at) VALUES(?,?,?,?)",(iid,"AUTOMATION",msg,utcnow())); _finish_workflow_step(conn,run,step,{"incident_id":iid,"message":msg})
                else: _finish_workflow_step(conn,run,step,{"reason":"incident unavailable"},"SKIPPED")
                continue
            if action=="WAIT_APPROVAL":
                needed=max(1,int(cfg.get("approvals") or step.get("approval_required") or 1)); count=conn.execute("SELECT COUNT(*) FROM workflow_approvals WHERE run_id=? AND step_id=? AND decision='APPROVED'",(run["run_id"],step["step_id"])).fetchone()[0]
                if count>=needed: _finish_workflow_step(conn,run,step,{"approvals":count}); continue
                conn.execute("UPDATE workflow_step_runs SET status='WAITING_APPROVAL' WHERE run_id=? AND step_id=?",(run["run_id"],step["step_id"])); conn.execute("UPDATE workflow_runs SET status='WAITING_APPROVAL',updated_at=? WHERE run_id=?",(utcnow(),run["run_id"])); continue
            if action=="QUEUE_COMMAND":
                cid,cstatus=queue_workflow_command(conn,run,step,cfg,context)
                if cstatus in {"SKIPPED"}: continue
                if not cid: _finish_workflow_step(conn,run,step,{},"FAILED",cstatus); continue
                cmd=conn.execute("SELECT * FROM commands WHERE command_id=?",(cid,)).fetchone(); status=cmd["status"] if cmd else "MISSING"
                if status=="COMPLETED":
                    try: result=json.loads(cmd["result_json"] or "{}")
                    except Exception: result={}
                    _finish_workflow_step(conn,run,step,{"command_id":cid,"command_status":status,"result":result}); continue
                if status in {"FAILED","REJECTED","EXPIRED","MISSING"}: _finish_workflow_step(conn,run,step,{"command_id":cid,"command_status":status},"FAILED",f"Command {status}"); continue
                run_status="BLOCKED" if status=="APPROVED_BLOCKED" else ("WAITING_APPROVAL" if status=="PENDING_APPROVAL" else "WAITING_COMMAND")
                conn.execute("UPDATE workflow_runs SET status=?,updated_at=? WHERE run_id=?",(run_status,utcnow(),run["run_id"])); continue
            if action=="VERIFY_HEALTH":
                aid=context.get("asset_id")
                # A verification step with no target is a real automation
                # failure.  A CONTINUE policy records it as a warning and
                # allows the workflow to complete with an honest result.
                if not aid and cfg.get("skip_if_missing"):
                    _finish_workflow_step(conn,run,step,{"reason":"no asset mapped"},"FAILED","No target asset available")
                    continue
                ar=conn.execute("SELECT * FROM assets WHERE asset_id=?",(aid,)).fetchone() if aid else None; minimum=int(cfg.get("minimum_health",80))
                if not ar and cfg.get("skip_if_missing"):
                    _finish_workflow_step(conn,run,step,{"reason":"asset unavailable","asset_id":aid},"FAILED","Target asset unavailable")
                    continue
                fresh=False
                if ar:
                    try:
                        seen=datetime.fromisoformat(str(ar["last_seen"]).replace("Z","+00:00"))
                        if seen.tzinfo is None: seen=seen.replace(tzinfo=timezone.utc)
                        fresh=0 <= (datetime.now(timezone.utc)-seen).total_seconds() <= int(CONFIG.get("workflow_health_freshness_seconds",45))
                    except (TypeError,ValueError): pass
                if ar and fresh and str(ar["status"]).upper()=="ONLINE" and int(ar["health"] or 0)>=minimum: _finish_workflow_step(conn,run,step,{"asset_id":aid,"health":ar["health"],"status":ar["status"],"last_seen":ar["last_seen"]}); continue
                conn.execute("UPDATE workflow_step_runs SET status='VERIFYING' WHERE run_id=? AND step_id=?",(run["run_id"],step["step_id"])); conn.execute("UPDATE workflow_runs SET status='VERIFYING',updated_at=? WHERE run_id=?",(utcnow(),run["run_id"])); continue
            _finish_workflow_step(conn,run,step,{},"FAILED",f"Unsupported workflow action {action}")
        except Exception as exc:
            _finish_workflow_step(conn,run,step,{},"FAILED",str(exc))


def execute_local_command(action: str) -> dict[str, Any]:
    action = action.upper()
    if action == "PING":
        return {"hostname": socket.gethostname(), "reachable": True, "time": utcnow()}
    if action == "HEALTH_CHECK":
        m = collect_local_metrics()
        return {k: m[k] for k in ("cpu", "memory", "disk", "network_rx_bps", "network_tx_bps", "uptime_seconds")}
    if action == "COLLECT_DIAGNOSTICS":
        vm = psutil.virtual_memory()
        return {"platform": platform.platform(), "cpu_count": psutil.cpu_count(), "memory_total": vm.total, "memory_available": vm.available, "boot_time": psutil.boot_time(), "interfaces": list(psutil.net_if_addrs().keys())}
    if action == "LIST_SERVICES":
        if platform.system() == "Windows":
            try:
                items = []
                for svc in psutil.win_service_iter():
                    info = svc.as_dict()
                    items.append({"name": info.get("name"), "status": info.get("status")})
                return {"services": items[:250], "count": len(items)}
            except Exception as exc:
                return {"error": str(exc)}
        return {"services": [], "note": "Windows service enumeration is available when running on the DPN Control Server."}
    return {"error": "unsupported command"}


def sweep_operational_state(conn: sqlite3.Connection) -> None:
    now = datetime.now(timezone.utc)
    # Transition and expire maintenance windows cleanly.
    conn.execute("UPDATE maintenance_windows SET status='ACTIVE' WHERE status='SCHEDULED' AND starts_at<=? AND ends_at>=?", (now.isoformat(), now.isoformat()))
    conn.execute("UPDATE maintenance_windows SET status='COMPLETED' WHERE status IN ('ACTIVE','SCHEDULED') AND ends_at<?", (now.isoformat(),))
    # Remote assets become OFFLINE after 45 seconds without agent telemetry.
    for item in rows(conn, "SELECT * FROM assets WHERE asset_id<>'DPN-CONTROL-SERVER'"):
        try:
            seen = datetime.fromisoformat(str(item["last_seen"]).replace("Z","+00:00"))
            if seen.tzinfo is None: seen=seen.replace(tzinfo=timezone.utc)
        except Exception:
            continue
        age=(now-seen).total_seconds()
        if age > 45 and item["status"] != "OFFLINE":
            conn.execute("UPDATE assets SET status='OFFLINE', health=0 WHERE asset_id=?", (item["asset_id"],))
            if not active_maintenance(conn,item["asset_id"]):
                source=f"{item['asset_id']}::heartbeat"
                exists=conn.execute("SELECT 1 FROM alerts WHERE source=? AND status='OPEN'",(source,)).fetchone()
                if not exists:
                    create_alert(conn,"CRITICAL",f"{item['hostname']} agent heartbeat lost",source,f"No Operational Agent telemetry received for {int(age)} seconds.",item["asset_id"])
    # Service heartbeats have the same truth model as agent telemetry. A
    # service registered without a heartbeat remains AWAITING_LINK; once a
    # heartbeat ages out it becomes OFFLINE and rolls up to its project.
    for service in rows(conn, "SELECT * FROM services WHERE service_id<>'svc-oc-api'"):
        stamp = str(service.get("last_heartbeat") or "")
        if not stamp:
            continue
        try:
            seen = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
            if seen.tzinfo is None: seen = seen.replace(tzinfo=timezone.utc)
        except (TypeError, ValueError):
            continue
        age = (now - seen).total_seconds()
        if age > 45 and str(service["status"]).upper() != "OFFLINE":
            conn.execute("UPDATE services SET status='OFFLINE',health=0,latency=0 WHERE service_id=?", (service["service_id"],))
            refresh_project_rollup(conn, service["project_id"])
    # Integration identities decay from ONLINE -> DEGRADED -> OFFLINE when their signed heartbeat disappears.
    for integ in rows(conn, "SELECT * FROM integrations WHERE last_seen IS NOT NULL"):
        try:
            seen=datetime.fromisoformat(str(integ["last_seen"]).replace("Z","+00:00"))
            if seen.tzinfo is None: seen=seen.replace(tzinfo=timezone.utc)
        except Exception:
            continue
        age=(now-seen).total_seconds(); new_status=integ["status"]; new_health=int(integ["health"] or 0)
        if age>90: new_status,new_health="OFFLINE",0
        elif age>30: new_status,new_health="DEGRADED",min(new_health,60)
        if new_status!=integ["status"]:
            conn.execute("UPDATE integrations SET status=?,health=? WHERE integration_id=?",(new_status,new_health,integ["integration_id"]))
            conn.execute("INSERT INTO events(event_type,source,message,created_at) VALUES(?,?,?,?)",("integration",integ["integration_id"],f"Integration state changed to {new_status} after {int(age)}s without heartbeat",utcnow()))
            if new_status=="OFFLINE":
                src=f"{integ['integration_id']}::heartbeat"
                if not conn.execute("SELECT 1 FROM alerts WHERE source=? AND status='OPEN'",(src,)).fetchone():
                    create_alert(conn,"HIGH",f"{integ['name']} integration link offline",src,f"No signed Integration Fabric heartbeat received for {int(age)} seconds.")
    conn.execute("UPDATE integration_routes SET status='STANDBY' WHERE last_event_at IS NOT NULL AND last_event_at<?",((now-timedelta(minutes=5)).isoformat(),))
    # Restore assets on next telemetry and close stale heartbeat alerts.

def process_embedded_commands(conn: sqlite3.Connection) -> None:
    queued = rows(conn, "SELECT * FROM commands WHERE asset_id='DPN-CONTROL-SERVER' AND status='QUEUED' ORDER BY id LIMIT 5")
    for cmd in queued:
        result = execute_local_command(cmd["action"])
        status = "FAILED" if result.get("error") else "COMPLETED"
        conn.execute("UPDATE commands SET status=?, result_json=?, completed_at=? WHERE command_id=? AND status='QUEUED'", (status, json.dumps(result), utcnow(), cmd["command_id"]))
        conn.execute("INSERT INTO events(event_type,source,message,created_at) VALUES(?,?,?,?)", ("command", "DPN-CONTROL-SERVER", f"Command {status.lower()}: {cmd['action']}", utcnow()))

def telemetry_loop() -> None:
    time.sleep(1.0)
    while True:
        try:
            payload = collect_local_metrics()
            conn = db()
            upsert_asset(conn, payload)
            evaluate_rules(conn, payload)
            process_embedded_commands(conn)
            process_workflow_runs(conn)
            sweep_operational_state(conn)
            limit = int(CONFIG.get("telemetry_retention_samples", 7200))
            conn.execute(
                "DELETE FROM telemetry_samples WHERE id IN (SELECT id FROM telemetry_samples WHERE asset_id=? ORDER BY id DESC LIMIT -1 OFFSET ?)",
                (payload["asset_id"], limit),
            )
            event_limit=int(CONFIG.get("event_log_retention",5000))
            conn.execute("DELETE FROM event_logs WHERE id IN (SELECT id FROM event_logs ORDER BY id DESC LIMIT -1 OFFSET ?)",(event_limit,))
            integration_limit=int(CONFIG.get("integration_event_retention",10000))
            conn.execute("DELETE FROM integration_events WHERE id IN (SELECT id FROM integration_events ORDER BY id DESC LIMIT -1 OFFSET ?)",(integration_limit,))
            workflow_limit=int(CONFIG.get("workflow_event_retention",10000))
            conn.execute("DELETE FROM workflow_events WHERE id IN (SELECT id FROM workflow_events ORDER BY id DESC LIMIT -1 OFFSET ?)",(workflow_limit,))
            conn.commit()
            conn.close()
        except Exception as exc:
            try:
                conn = db(); conn.execute("INSERT INTO events(event_type,source,message,created_at) VALUES(?,?,?,?)", ("error", "Telemetry Engine", str(exc)[:240], utcnow())); conn.commit(); conn.close()
            except Exception:
                pass
        time.sleep(max(2, int(CONFIG.get("telemetry_interval_seconds", 5))))


_telemetry_thread_started = False


@app.get("/")
def root() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")



class BootstrapRequest(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=12, max_length=256)
    display_name: str = Field(default="DPN Executive", min_length=2, max_length=120)


class LoginRequest(BaseModel):
    username: str
    password: str
    mfa_code: str | None = None
    recovery_code: str | None = None


class MFASetupRequest(BaseModel):
    password: str


class MFAConfirmRequest(BaseModel):
    code: str


def request_ip(request: Request) -> str:
    return request.client.host if request.client else ""


def create_session(conn: sqlite3.Connection, principal_id: str, request: Request) -> tuple[str, dict[str, Any]]:
    raw = secrets.token_urlsafe(48)
    sid = f"SES-{uuid.uuid4().hex[:12].upper()}"
    now = datetime.now(timezone.utc)
    expires = now + timedelta(hours=max(1, int(CONFIG.get("session_hours", 12))))
    conn.execute(
        "INSERT INTO sessions(session_id,principal_id,token_hash,created_at,expires_at,last_seen,ip_address,user_agent,revoked) VALUES(?,?,?,?,?,?,?,?,0)",
        (sid, principal_id, token_hash(raw), now.isoformat(), expires.isoformat(), now.isoformat(), request_ip(request), request.headers.get("User-Agent", "")[:300]),
    )
    identity = session_identity(conn, raw)
    return raw, identity or {}


@app.get("/api/v1/setup/status")
def setup_status() -> dict[str, Any]:
    conn = db(); count = conn.execute("SELECT COUNT(*) FROM credentials").fetchone()[0]; conn.close()
    return {"setup_required": count == 0, "authentication_enforced": True, "version": VERSION, "instance_id": CONFIG["instance_id"]}


@app.post("/api/v1/setup/bootstrap")
def setup_bootstrap(payload: BootstrapRequest, request: Request) -> dict[str, Any]:
    if request_ip(request) not in {"127.0.0.1", "::1", "localhost", "testclient"}:
        raise HTTPException(status_code=403, detail="Initial DPN Identity setup is local-Control-Server only")
    conn = db()
    if conn.execute("SELECT COUNT(*) FROM credentials").fetchone()[0] != 0:
        conn.close(); raise HTTPException(status_code=409, detail="DPN Identity has already been initialized")
    principal_id = "USR-EXEC-01"
    if not conn.execute("SELECT 1 FROM principals WHERE principal_id=?", (principal_id,)).fetchone():
        conn.execute("INSERT INTO principals(principal_id,display_name,principal_type,status,created_at) VALUES(?,?,?,?,?)", (principal_id, payload.display_name, "USER", "ACTIVE", utcnow()))
        conn.execute("INSERT OR IGNORE INTO principal_roles(principal_id,role_id) VALUES(?,?)", (principal_id, "ROLE-EXEC"))
    else:
        conn.execute("UPDATE principals SET display_name=?,status='ACTIVE' WHERE principal_id=?", (payload.display_name, principal_id))
    salt, digest = password_digest(payload.password)
    conn.execute("INSERT INTO credentials(principal_id,username,password_salt,password_hash,password_changed_at) VALUES(?,?,?,?,?)", (principal_id, payload.username.lower().strip(), salt, digest, utcnow()))
    raw, identity = create_session(conn, principal_id, request)
    security_audit(conn, principal_id, "IDENTITY_BOOTSTRAP", "SUCCESS", "Initial Level 4 executive identity created", request_ip(request))
    conn.commit(); conn.close()
    return {"token": raw, "identity": identity, "mfa_required": False}


@app.post("/api/v1/auth/login")
def auth_login(payload: LoginRequest, request: Request) -> dict[str, Any]:
    conn = db()
    row = conn.execute("SELECT c.*,p.status,p.display_name FROM credentials c JOIN principals p ON p.principal_id=c.principal_id WHERE lower(c.username)=lower(?)", (payload.username.strip(),)).fetchone()
    if not row:
        security_audit(conn, None, "LOGIN", "FAILED", f"Unknown username {payload.username[:64]}", request_ip(request)); conn.commit(); conn.close(); raise HTTPException(status_code=401, detail="Invalid credentials")
    item = dict(row)
    if item["status"] != "ACTIVE":
        conn.close(); raise HTTPException(status_code=403, detail="Identity disabled")
    if item.get("locked_until"):
        try:
            locked = datetime.fromisoformat(item["locked_until"].replace("Z", "+00:00"))
            if locked.tzinfo is None: locked = locked.replace(tzinfo=timezone.utc)
            if locked > datetime.now(timezone.utc):
                conn.close(); raise HTTPException(status_code=429, detail="Identity temporarily locked")
        except HTTPException: raise
        except Exception: pass
    if not password_matches(payload.password, item["password_salt"], item["password_hash"]):
        attempts = int(item.get("failed_attempts") or 0) + 1
        locked_until = (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat() if attempts >= 5 else None
        conn.execute("UPDATE credentials SET failed_attempts=?,locked_until=? WHERE principal_id=?", (0 if locked_until else attempts, locked_until, item["principal_id"]))
        security_audit(conn, item["principal_id"], "LOGIN", "FAILED", "Password verification failed", request_ip(request)); conn.commit(); conn.close(); raise HTTPException(status_code=401, detail="Invalid credentials")
    if bool(item.get("mfa_enabled")):
        mfa_ok = bool(payload.mfa_code and verify_totp(item.get("mfa_secret") or "", payload.mfa_code))
        if not mfa_ok and payload.recovery_code:
            rh = recovery_hash(payload.recovery_code)
            rc = conn.execute("SELECT id FROM recovery_codes WHERE principal_id=? AND code_hash=? AND used_at IS NULL", (item["principal_id"], rh)).fetchone()
            if rc:
                conn.execute("UPDATE recovery_codes SET used_at=? WHERE id=?", (utcnow(), rc["id"])); mfa_ok = True
        if not mfa_ok:
            security_audit(conn, item["principal_id"], "MFA", "FAILED", "MFA verification failed", request_ip(request)); conn.commit(); conn.close(); raise HTTPException(status_code=401, detail="MFA code required or invalid", headers={"X-DPN-MFA":"required"})
    conn.execute("UPDATE credentials SET failed_attempts=0,locked_until=NULL,last_login_at=? WHERE principal_id=?", (utcnow(), item["principal_id"]))
    raw, identity = create_session(conn, item["principal_id"], request)
    security_audit(conn, item["principal_id"], "LOGIN", "SUCCESS", "Operator session established", request_ip(request))
    conn.commit(); conn.close()
    return {"token": raw, "identity": identity, "mfa_required": bool(item.get("mfa_enabled"))}


@app.get("/api/v1/auth/me")
def auth_me(request: Request) -> dict[str, Any]:
    return request.state.identity


@app.post("/api/v1/auth/logout")
def auth_logout(request: Request) -> dict[str, str]:
    identity = request.state.identity; conn = db(); conn.execute("UPDATE sessions SET revoked=1 WHERE session_id=?", (identity["session_id"],)); security_audit(conn, identity["principal_id"], "LOGOUT", "SUCCESS", "Session revoked", request_ip(request)); conn.commit(); conn.close(); return {"status":"logged_out"}


@app.get("/api/v1/auth/sessions")
def auth_sessions(request: Request) -> list[dict[str, Any]]:
    identity = request.state.identity; conn = db(); out = rows(conn, "SELECT session_id,created_at,expires_at,last_seen,ip_address,user_agent,revoked FROM sessions WHERE principal_id=? ORDER BY created_at DESC LIMIT 25", (identity["principal_id"],)); conn.close(); return out


@app.post("/api/v1/auth/sessions/{session_id}/revoke")
def auth_revoke_session(session_id: str, request: Request) -> dict[str, str]:
    identity = request.state.identity; conn = db(); cur = conn.execute("UPDATE sessions SET revoked=1 WHERE session_id=? AND principal_id=?", (session_id, identity["principal_id"])); conn.commit(); conn.close()
    if not cur.rowcount: raise HTTPException(status_code=404, detail="Session not found")
    return {"session_id": session_id, "status": "revoked"}


@app.post("/api/v1/auth/mfa/setup")
def mfa_setup(payload: MFASetupRequest, request: Request) -> dict[str, Any]:
    identity = request.state.identity; conn = db(); cred = conn.execute("SELECT * FROM credentials WHERE principal_id=?", (identity["principal_id"],)).fetchone()
    if not cred or not password_matches(payload.password, cred["password_salt"], cred["password_hash"]): conn.close(); raise HTTPException(status_code=401, detail="Password verification failed")
    secret = base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")
    conn.execute("UPDATE credentials SET mfa_pending_secret=? WHERE principal_id=?", (secret, identity["principal_id"]))
    security_audit(conn, identity["principal_id"], "MFA_SETUP", "PENDING", "TOTP secret generated", request_ip(request)); conn.commit(); conn.close()
    label = urllib.parse.quote(f"DPN Operational Control:{identity.get('username') or identity['principal_id']}")
    issuer = urllib.parse.quote("DPN Technology")
    return {"secret": secret, "otpauth_uri": f"otpauth://totp/{label}?secret={secret}&issuer={issuer}&digits=6&period=30"}


@app.post("/api/v1/auth/mfa/confirm")
def mfa_confirm(payload: MFAConfirmRequest, request: Request) -> dict[str, Any]:
    identity = request.state.identity; conn = db(); cred = conn.execute("SELECT * FROM credentials WHERE principal_id=?", (identity["principal_id"],)).fetchone()
    secret = (cred["mfa_pending_secret"] if cred else "") or (cred["mfa_secret"] if cred and not cred["mfa_enabled"] else "")
    if not secret or not verify_totp(secret, payload.code): conn.close(); raise HTTPException(status_code=400, detail="Invalid MFA code")
    conn.execute("UPDATE credentials SET mfa_secret=?,mfa_pending_secret='',mfa_enabled=1 WHERE principal_id=?", (secret, identity["principal_id"]))
    conn.execute("DELETE FROM recovery_codes WHERE principal_id=?", (identity["principal_id"],))
    codes = [secrets.token_hex(5).upper() for _ in range(8)]
    for code in codes: conn.execute("INSERT INTO recovery_codes(principal_id,code_hash,created_at) VALUES(?,?,?)", (identity["principal_id"], recovery_hash(code), utcnow()))
    security_audit(conn, identity["principal_id"], "MFA_ENABLED", "SUCCESS", "TOTP MFA enabled; recovery codes issued", request_ip(request)); conn.commit(); conn.close()
    return {"status":"enabled","recovery_codes":codes}


@app.get("/api/v1/security/audit")
def security_audit_log(limit: int = Query(default=100, ge=1, le=500)) -> list[dict[str, Any]]:
    conn = db(); out = rows(conn, "SELECT * FROM security_audit ORDER BY id DESC LIMIT ?", (limit,)); conn.close(); return out


@app.get("/api/v1/overview")
def overview() -> dict[str, Any]:
    conn = db()
    payload = {
        "projects": rows(conn, "SELECT * FROM projects ORDER BY id"),
        "services": rows(conn, "SELECT * FROM services ORDER BY id"),
        "alerts": rows(conn, "SELECT * FROM alerts WHERE status='OPEN' ORDER BY id DESC"),
        "incidents": rows(conn, "SELECT * FROM incidents ORDER BY id DESC"),
        "events": rows(conn, "SELECT * FROM events ORDER BY id DESC LIMIT 16"),
        "assets": rows(conn, "SELECT * FROM assets ORDER BY CASE WHEN asset_type='CONTROL_SERVER' THEN 0 ELSE 1 END, hostname"),
        "rules": rows(conn, "SELECT * FROM alert_rules ORDER BY id"),
        "commands": rows(conn, "SELECT * FROM commands ORDER BY id DESC LIMIT 10"),
        "maintenance": rows(conn, "SELECT * FROM maintenance_windows ORDER BY starts_at DESC LIMIT 40"),
        "event_logs": rows(conn, "SELECT * FROM event_logs ORDER BY id DESC LIMIT 30"),
        "event_stream": unified_event_stream(conn, 160),
        "notification_routes": rows(conn, "SELECT * FROM notification_routes ORDER BY id"),
        "notification_log": rows(conn, "SELECT * FROM notification_log ORDER BY id DESC LIMIT 20"),
        "principals": rows(conn, "SELECT p.*,c.username,c.mfa_enabled,c.last_login_at,GROUP_CONCAT(pr.role_id) roles FROM principals p LEFT JOIN credentials c ON c.principal_id=p.principal_id LEFT JOIN principal_roles pr ON pr.principal_id=p.principal_id GROUP BY p.principal_id ORDER BY p.id"),
        "roles": rows(conn, "SELECT * FROM roles ORDER BY clearance DESC"),
        "agent_identities": rows(conn, "SELECT * FROM agent_identities ORDER BY enrolled_at DESC"),
        "identity_groups": rows(conn, "SELECT g.*,GROUP_CONCAT(DISTINCT gm.principal_id) member_ids,GROUP_CONCAT(DISTINCT gr.role_id) role_ids FROM identity_groups g LEFT JOIN identity_group_members gm ON gm.group_id=g.group_id LEFT JOIN identity_group_roles gr ON gr.group_id=g.group_id GROUP BY g.group_id ORDER BY g.name"),
        "identity_clients": rows(conn, "SELECT * FROM identity_clients ORDER BY name"),
        "identity_sessions": rows(conn, "SELECT s.session_id,s.principal_id,s.created_at,s.expires_at,s.last_seen,s.ip_address,s.user_agent,s.revoked,p.display_name,c.username FROM sessions s JOIN principals p ON p.principal_id=s.principal_id LEFT JOIN credentials c ON c.principal_id=s.principal_id WHERE s.revoked=0 ORDER BY s.last_seen DESC LIMIT 60"),
        "security_audit": rows(conn, "SELECT * FROM security_audit ORDER BY id DESC LIMIT 60"),
        "zero_trust": zero_trust_posture(conn),
        "integrations": rows(conn, "SELECT * FROM integrations ORDER BY id"),
        "integration_events": rows(conn, "SELECT * FROM integration_events ORDER BY id DESC LIMIT 50"),
        "integration_routes": rows(conn, "SELECT * FROM integration_routes ORDER BY id"),
        "workflows": rows(conn, "SELECT w.*, (SELECT COUNT(*) FROM workflow_steps s WHERE s.workflow_id=w.workflow_id) step_count FROM workflow_definitions w ORDER BY id"),
        "workflow_runs": rows(conn, "SELECT r.*,w.name workflow_name,w.risk workflow_risk FROM workflow_runs r JOIN workflow_definitions w ON w.workflow_id=r.workflow_id ORDER BY r.id DESC LIMIT 80"),
        "workflow_events": rows(conn, "SELECT * FROM workflow_events ORDER BY id DESC LIMIT 80"),
        "pending_commands": rows(conn, "SELECT * FROM commands WHERE status IN ('PENDING_APPROVAL','APPROVED_BLOCKED') ORDER BY id DESC LIMIT 50"),
        "privileged_commands_enabled": bool(CONFIG.get("privileged_commands_enabled", False)),
        "workflow_engine_enabled": bool(CONFIG.get("workflow_engine_enabled", True)),
        "legacy_agent_key_enabled": bool(CONFIG.get("legacy_agent_key_enabled", True)),
        "generated_at": utcnow(),
    }
    conn.close()
    return payload


@app.get("/api/v1/projects")
def projects() -> list[dict[str, Any]]:
    conn = db(); out = rows(conn, "SELECT * FROM projects ORDER BY name"); conn.close(); return out


@app.get("/api/v1/services")
def services() -> list[dict[str, Any]]:
    conn = db(); out = rows(conn, "SELECT * FROM services ORDER BY name"); conn.close(); return out


class ProjectUpdate(BaseModel):
    name: str | None = None
    category: str | None = None
    status: str | None = None
    health: int | None = Field(default=None, ge=0, le=100)
    version: str | None = None
    owner: str | None = None
    environment: str | None = None
    description: str | None = None


class ProjectCreate(BaseModel):
    name: str = Field(min_length=1, max_length=160)
    category: str = Field(default="Operations", min_length=1, max_length=80)
    owner: str = Field(default="DPN Technology", min_length=1, max_length=120)
    environment: str = Field(default="Development", min_length=1, max_length=80)
    version: str = Field(default="", max_length=40)
    description: str = Field(default="", max_length=2000)


class ServiceCreate(BaseModel):
    project_id: str = Field(min_length=3, max_length=80)
    name: str = Field(min_length=1, max_length=160)
    host: str = Field(min_length=1, max_length=255)


def _clean_required(value: str, label: str) -> str:
    value = value.strip()
    if not value:
        raise HTTPException(status_code=422, detail=f"{label} cannot be blank")
    return value


def refresh_project_rollup(conn: sqlite3.Connection, project_id: str) -> None:
    services = rows(conn, "SELECT status,health FROM services WHERE project_id=?", (project_id,))
    if not services:
        return
    statuses = {str(s["status"] or "AWAITING_LINK").upper() for s in services}
    health = round(sum(int(s["health"] or 0) for s in services) / len(services))
    if statuses == {"ONLINE"}:
        status = "ONLINE"
    elif statuses & {"CRITICAL", "OFFLINE"}:
        status = "OFFLINE"
    elif statuses & {"DEGRADED", "MAINTENANCE"}:
        status = "DEGRADED"
    elif statuses == {"AWAITING_LINK"}:
        status = "AWAITING_LINK"
    else:
        status = "DEGRADED"
    conn.execute("UPDATE projects SET status=?,health=? WHERE project_id=?", (status, health, project_id))


@app.post("/api/v1/projects", status_code=201)
def create_project(payload: ProjectCreate, request: Request) -> dict[str, Any]:
    project_id = f"DPN-PROJ-{uuid.uuid4().hex[:8].upper()}"
    name = _clean_required(payload.name, "Project name")
    conn = db()
    conn.execute("INSERT INTO projects(project_id,name,category,status,health,version,owner,environment,description) VALUES(?,?,?,?,?,?,?,?,?)", (project_id, name, _clean_required(payload.category, "Category"), "AWAITING_LINK", 0, payload.version.strip(), _clean_required(payload.owner, "Owner"), _clean_required(payload.environment, "Environment"), payload.description.strip()))
    security_audit(conn, request.state.identity["principal_id"], "PROJECT_CREATED", "SUCCESS", project_id, request_ip(request))
    conn.commit(); row = dict(conn.execute("SELECT * FROM projects WHERE project_id=?", (project_id,)).fetchone()); conn.close()
    return row


@app.patch("/api/v1/projects/{project_id}")
def update_project(project_id: str, payload: ProjectUpdate, request: Request) -> dict[str,Any]:
    fields=[]; params=[]
    for key in ("name","category","status","health","version","owner","environment","description"):
        value=getattr(payload,key)
        if value is not None:
            if isinstance(value, str):
                value = _clean_required(value, key.replace("_", " ").title())
            fields.append(f"{key}=?"); params.append(value.upper() if key=="status" else value)
    if not fields: raise HTTPException(status_code=400,detail="No project fields supplied")
    params.append(project_id); conn=db(); cur=conn.execute(f"UPDATE projects SET {', '.join(fields)} WHERE project_id=?",tuple(params))
    if not cur.rowcount: conn.close(); raise HTTPException(status_code=404,detail="Project not found")
    security_audit(conn,request.state.identity["principal_id"],"PROJECT_UPDATED","SUCCESS",project_id,request_ip(request)); conn.commit(); out=dict(conn.execute("SELECT * FROM projects WHERE project_id=?",(project_id,)).fetchone()); conn.close(); return out


class ServiceUpdate(BaseModel):
    project_id: str | None = None
    name: str | None = None
    host: str | None = None
    status: str | None = None
    health: int | None = Field(default=None, ge=0, le=100)
    latency: int | None = Field(default=None, ge=0)


@app.post("/api/v1/services", status_code=201)
def create_service(payload: ServiceCreate, request: Request) -> dict[str, Any]:
    project_id = _clean_required(payload.project_id, "Project ID")
    name = _clean_required(payload.name, "Service name")
    host = _clean_required(payload.host, "Host")
    conn = db()
    if not conn.execute("SELECT 1 FROM projects WHERE project_id=?", (project_id,)).fetchone():
        conn.close(); raise HTTPException(status_code=404, detail="Project not found")
    service_id = f"svc-{uuid.uuid4().hex[:12]}"
    conn.execute("INSERT INTO services(service_id,project_id,name,host,status,health,latency,last_heartbeat) VALUES(?,?,?,?,?,?,?,?)", (service_id, project_id, name, host, "AWAITING_LINK", 0, 0, ""))
    refresh_project_rollup(conn, project_id)
    security_audit(conn, request.state.identity["principal_id"], "SERVICE_CREATED", "SUCCESS", service_id, request_ip(request))
    conn.commit(); row = dict(conn.execute("SELECT * FROM services WHERE service_id=?", (service_id,)).fetchone()); conn.close()
    return row


@app.patch("/api/v1/services/{service_id}")
def update_service(service_id: str, payload: ServiceUpdate, request: Request) -> dict[str,Any]:
    fields=[]; params=[]
    for key in ("project_id","name","host","status","health","latency"):
        value=getattr(payload,key)
        if value is not None:
            if isinstance(value, str):
                value = _clean_required(value, key.replace("_", " ").title())
            fields.append(f"{key}=?"); params.append(value.upper() if key=="status" else value)
    if not fields: raise HTTPException(status_code=400,detail="No service fields supplied")
    conn=db()
    existing = conn.execute("SELECT project_id FROM services WHERE service_id=?", (service_id,)).fetchone()
    if not existing:
        conn.close(); raise HTTPException(status_code=404,detail="Service not found")
    old_project = existing["project_id"]
    new_project = payload.project_id or old_project
    if payload.project_id and not conn.execute("SELECT 1 FROM projects WHERE project_id=?", (payload.project_id,)).fetchone():
        conn.close(); raise HTTPException(status_code=404,detail="Project not found")
    params.append(service_id); cur=conn.execute(f"UPDATE services SET {', '.join(fields)} WHERE service_id=?",tuple(params))
    if not cur.rowcount: conn.close(); raise HTTPException(status_code=404,detail="Service not found")
    refresh_project_rollup(conn, old_project)
    if new_project != old_project:
        refresh_project_rollup(conn, new_project)
    security_audit(conn,request.state.identity["principal_id"],"SERVICE_UPDATED","SUCCESS",service_id,request_ip(request)); conn.commit(); out=dict(conn.execute("SELECT * FROM services WHERE service_id=?",(service_id,)).fetchone()); conn.close(); return out



class AssetUpdate(BaseModel):
    hostname: str | None = None
    asset_type: str | None = None
    os_name: str | None = None
    os_version: str | None = None
    ip_address: str | None = None
    status: str | None = None
    health: int | None = Field(default=None, ge=0, le=100)
    cpu: float | None = Field(default=None, ge=0)
    memory: float | None = Field(default=None, ge=0)
    disk: float | None = Field(default=None, ge=0)
    agent_version: str | None = None


@app.patch("/api/v1/assets/{asset_id}")
def update_asset(asset_id: str, payload: AssetUpdate, request: Request) -> dict[str, Any]:
    fields=[]; params=[]
    for key in ("hostname","asset_type","os_name","os_version","ip_address","status","health","cpu","memory","disk","agent_version"):
        value=getattr(payload,key)
        if value is not None:
            fields.append(f"{key}=?"); params.append(value.upper() if key=="status" else value)
    if not fields:
        raise HTTPException(status_code=400, detail="No asset fields supplied")
    params.append(asset_id)
    conn=db(); cur=conn.execute(f"UPDATE assets SET {', '.join(fields)} WHERE asset_id=?", tuple(params))
    if not cur.rowcount:
        conn.close(); raise HTTPException(status_code=404, detail="Asset not found")
    security_audit(conn, request.state.identity["principal_id"], "ASSET_UPDATED", "SUCCESS", asset_id, request_ip(request))
    conn.commit(); out=dict(conn.execute("SELECT * FROM assets WHERE asset_id=?", (asset_id,)).fetchone()); conn.close(); return out


class ServiceDependencyCreate(BaseModel):
    service_id: str
    depends_on_service_id: str
    dependency_type: str = "HARD"


@app.post("/api/v1/service-dependencies")
def create_service_dependency(payload: ServiceDependencyCreate, request: Request) -> dict[str, Any]:
    conn=db()
    if payload.service_id == payload.depends_on_service_id:
        conn.close(); raise HTTPException(status_code=400, detail="A service cannot depend on itself")
    if not conn.execute("SELECT 1 FROM services WHERE service_id=?", (payload.service_id,)).fetchone():
        conn.close(); raise HTTPException(status_code=404, detail="Source service not found")
    if not conn.execute("SELECT 1 FROM services WHERE service_id=?", (payload.depends_on_service_id,)).fetchone():
        conn.close(); raise HTTPException(status_code=404, detail="Dependency service not found")
    dependency_type = payload.dependency_type.upper().strip()
    if dependency_type not in {"HARD", "SOFT"}:
        conn.close(); raise HTTPException(status_code=422, detail="dependency_type must be HARD or SOFT")
    # An edge A -> B means A depends on B. Adding A -> B is invalid when B
    # already reaches A through the dependency graph.
    frontier = [payload.depends_on_service_id]; visited = set()
    while frontier:
        current = frontier.pop()
        if current in visited: continue
        visited.add(current)
        if current == payload.service_id:
            conn.close(); raise HTTPException(status_code=409, detail="Dependency would create a cycle")
        frontier.extend(r[0] for r in conn.execute("SELECT depends_on_service_id FROM service_dependencies WHERE service_id=?", (current,)))
    existing = conn.execute("SELECT * FROM service_dependencies WHERE service_id=? AND depends_on_service_id=?", (payload.service_id, payload.depends_on_service_id)).fetchone()
    if existing:
        out=dict(existing); conn.close(); return out
    cur=conn.execute("INSERT INTO service_dependencies(service_id,depends_on_service_id,dependency_type) VALUES(?,?,?)", (payload.service_id, payload.depends_on_service_id, dependency_type))
    dep_id=cur.lastrowid
    security_audit(conn, request.state.identity["principal_id"], "SERVICE_DEPENDENCY_CREATED", "SUCCESS", f"{payload.service_id}->{payload.depends_on_service_id}", request_ip(request))
    conn.commit(); out=dict(conn.execute("SELECT * FROM service_dependencies WHERE id=?", (dep_id,)).fetchone()); conn.close(); return out


@app.delete("/api/v1/service-dependencies/{dependency_id}")
def delete_service_dependency(dependency_id: int, request: Request) -> dict[str, bool]:
    conn=db(); row=conn.execute("SELECT * FROM service_dependencies WHERE id=?", (dependency_id,)).fetchone()
    if not row:
        conn.close(); raise HTTPException(status_code=404, detail="Dependency not found")
    conn.execute("DELETE FROM service_dependencies WHERE id=?", (dependency_id,))
    security_audit(conn, request.state.identity["principal_id"], "SERVICE_DEPENDENCY_DELETED", "SUCCESS", str(dependency_id), request_ip(request))
    conn.commit(); conn.close(); return {"deleted": True}


class TopologyProjectNote(BaseModel):
    message: str = Field(min_length=3, max_length=1200)
    severity: str = "INFO"


@app.post("/api/v1/topology/projects/{project_id}/notes")
def create_topology_project_note(project_id: str, payload: TopologyProjectNote, request: Request) -> dict[str, Any]:
    conn=db(); prow=conn.execute("SELECT * FROM projects WHERE project_id=?", (project_id,)).fetchone()
    if not prow:
        conn.close(); raise HTTPException(status_code=404, detail="Project not found")
    principal = request.state.identity
    source = f"{project_id}::{principal.get('username') or principal.get('principal_id')}"
    message = f"[{payload.severity.upper()}] {payload.message.strip()}"
    conn.execute("INSERT INTO events(event_type,source,message,created_at) VALUES(?,?,?,?)", ("topology_note", source, message, utcnow()))
    security_audit(conn, principal["principal_id"], "TOPOLOGY_NOTE_CREATED", "SUCCESS", project_id, request_ip(request))
    conn.commit(); row=conn.execute("SELECT * FROM events ORDER BY id DESC LIMIT 1").fetchone(); conn.close(); return dict(row)


@app.get("/api/v1/events")
def unified_events(source_type: str | None = None, severity: str | None = None, q: str | None = None, limit: int = Query(default=250, ge=1, le=1000)) -> list[dict[str,Any]]:
    conn=db(); out=unified_event_stream(conn,1000); conn.close()
    if source_type: out=[e for e in out if e["source_type"]==source_type.upper()]
    if severity: out=[e for e in out if e["severity"]==severity.upper()]
    if q:
        needle=q.lower(); out=[e for e in out if needle in f"{e.get('source','')} {e.get('event_type','')} {e.get('message','')} {e.get('asset_id','')}".lower()]
    return out[:limit]


@app.get("/api/v1/alerts")
def alerts() -> list[dict[str, Any]]:
    conn = db(); out = rows(conn, "SELECT * FROM alerts ORDER BY id DESC"); conn.close(); return out


@app.post("/api/v1/alerts/{alert_id}/acknowledge")
def acknowledge(alert_id: str) -> dict[str, str]:
    conn = db()
    cur = conn.execute("UPDATE alerts SET status='ACKNOWLEDGED', acknowledged_at=? WHERE alert_id=?", (utcnow(), alert_id))
    if cur.rowcount == 0:
        conn.close(); raise HTTPException(status_code=404, detail="Alert not found")
    conn.execute("INSERT INTO events(event_type,source,message,created_at) VALUES(?,?,?,?)", ("alert", "Operational Control", f"Alert {alert_id} acknowledged", utcnow()))
    conn.commit(); conn.close()
    return {"status": "acknowledged", "alert_id": alert_id}


class Heartbeat(BaseModel):
    service_id: str
    status: str = "ONLINE"
    health: int = Field(default=100, ge=0, le=100)
    latency: int = Field(default=0, ge=0)


@app.post("/api/v1/heartbeat")
def heartbeat(payload: Heartbeat) -> dict[str, str]:
    conn = db()
    timestamp = utcnow()
    cur = conn.execute("UPDATE services SET status=?, health=?, latency=?, last_heartbeat=? WHERE service_id=?", (payload.status.upper(), payload.health, payload.latency, timestamp, payload.service_id))
    if cur.rowcount == 0:
        conn.close(); raise HTTPException(status_code=404, detail="Service not registered")
    service = conn.execute("SELECT project_id FROM services WHERE service_id=?", (payload.service_id,)).fetchone()
    if service:
        refresh_project_rollup(conn, service["project_id"])
    conn.execute("INSERT INTO events(event_type,source,message,created_at) VALUES(?,?,?,?)", ("heartbeat", payload.service_id, f"Heartbeat: {payload.status.upper()} / {payload.health}%", utcnow()))
    conn.commit(); conn.close()
    return {"status": "accepted", "service_id": payload.service_id}


class AgentTelemetry(BaseModel):
    asset_id: str
    hostname: str
    asset_type: str = "WINDOWS_HOST"
    os_name: str = "Windows"
    os_version: str = ""
    ip_address: str = ""
    status: str = "ONLINE"
    health: int = Field(default=100, ge=0, le=100)
    cpu: float = Field(default=0, ge=0, le=100)
    memory: float = Field(default=0, ge=0, le=100)
    disk: float = Field(default=0, ge=0, le=100)
    network_rx_bps: float = Field(default=0, ge=0)
    network_tx_bps: float = Field(default=0, ge=0)
    uptime_seconds: int = Field(default=0, ge=0)
    latency: float = Field(default=0, ge=0)
    agent_version: str = VERSION
    metadata: dict[str, Any] = Field(default_factory=dict)


def derive_agent_key(agent_id: str, version: int = 1) -> str:
    material = f"{agent_id}:{version}".encode("utf-8")
    digest = hmac.new(str(CONFIG["agent_master_key"]).encode("utf-8"), material, hashlib.sha256).digest()
    return _b64e(digest)


def require_agent_key(key: str | None, agent_id: str | None = None, nonce: str | None = None, asset_id: str | None = None) -> dict[str, Any] | None:
    if agent_id:
        conn = db(); row = conn.execute("SELECT * FROM agent_identities WHERE agent_id=? AND status='ACTIVE'", (agent_id,)).fetchone()
        if not row:
            conn.close(); raise HTTPException(status_code=401, detail="Unknown DPN agent identity")
        item = dict(row)
        if asset_id and item["asset_id"] != asset_id:
            conn.close(); raise HTTPException(status_code=403, detail="Agent identity is not authorized for this asset")
        expected = derive_agent_key(agent_id, int(item.get("secret_version") or 1))
        if not key or not secrets.compare_digest(key, expected):
            conn.close(); raise HTTPException(status_code=401, detail="Invalid DPN agent credential")
        if not nonce or len(nonce) < 12:
            conn.close(); raise HTTPException(status_code=401, detail="Agent nonce required")
        try:
            conn.execute("INSERT INTO agent_nonces(agent_id,nonce,seen_at) VALUES(?,?,?)", (agent_id, nonce[:160], utcnow()))
        except sqlite3.IntegrityError:
            conn.close(); raise HTTPException(status_code=409, detail="Agent replay detected")
        cutoff = (datetime.now(timezone.utc)-timedelta(minutes=15)).isoformat()
        conn.execute("DELETE FROM agent_nonces WHERE seen_at<?", (cutoff,))
        conn.execute("UPDATE agent_identities SET last_seen=? WHERE agent_id=?", (utcnow(), agent_id))
        conn.commit(); conn.close(); return item
    if CONFIG.get("legacy_agent_key_enabled", True) and key and secrets.compare_digest(key, CONFIG["agent_key"]):
        return None
    raise HTTPException(status_code=401, detail="Invalid DPN agent key")


def sign_command_for_asset(conn: sqlite3.Connection, command: dict[str, Any]) -> str:
    row = conn.execute("SELECT * FROM agent_identities WHERE asset_id=? AND status='ACTIVE'", (command["asset_id"],)).fetchone()
    if not row:
        return ""
    agent = dict(row); key = derive_agent_key(agent["agent_id"], int(agent.get("secret_version") or 1)).encode("utf-8")
    canonical = "|".join([command["command_id"], command["asset_id"], command["action"], command.get("parameters_json") or "{}", command.get("expires_at") or ""])
    return hmac.new(key, canonical.encode("utf-8"), hashlib.sha256).hexdigest()


@app.post("/api/v1/agents/telemetry")
def agent_telemetry(payload: AgentTelemetry, x_dpn_agent_key: str | None = Header(default=None), x_dpn_agent_id: str | None = Header(default=None), x_dpn_nonce: str | None = Header(default=None)) -> dict[str, Any]:
    require_agent_key(x_dpn_agent_key, x_dpn_agent_id, x_dpn_nonce, payload.asset_id)
    item = payload.model_dump()
    item["last_seen"] = utcnow()
    conn = db(); upsert_asset(conn, item); evaluate_rules(conn, item); conn.execute("UPDATE alerts SET status='RESOLVED', acknowledged_at=? WHERE source=? AND status='OPEN'", (utcnow(),f"{payload.asset_id}::heartbeat")); conn.commit(); conn.close()
    return {"status": "accepted", "asset_id": payload.asset_id, "time": item["last_seen"]}



class EnrollmentTokenRequest(BaseModel):
    asset_hint: str = ""
    expires_minutes: int = Field(default=30, ge=5, le=1440)


class AgentEnrollRequest(BaseModel):
    token: str
    asset_id: str
    hostname: str


@app.post("/api/v1/agent-enrollment/tokens")
def create_agent_enrollment_token(payload: EnrollmentTokenRequest, request: Request) -> dict[str, Any]:
    identity = request.state.identity
    raw = secrets.token_urlsafe(30)
    now = datetime.now(timezone.utc); expires = now + timedelta(minutes=payload.expires_minutes)
    conn = db(); conn.execute("INSERT INTO agent_enrollment_tokens(token_hash,created_by,asset_hint,created_at,expires_at) VALUES(?,?,?,?,?)", (token_hash(raw), identity["principal_id"], payload.asset_hint, now.isoformat(), expires.isoformat())); security_audit(conn, identity["principal_id"], "AGENT_ENROLLMENT_TOKEN", "SUCCESS", f"Enrollment token issued for {payload.asset_hint or 'unspecified asset'}", request_ip(request)); conn.commit(); conn.close()
    return {"token": raw, "expires_at": expires.isoformat(), "asset_hint": payload.asset_hint}


@app.get("/api/v1/agent-enrollment")
def list_agent_identities() -> dict[str, Any]:
    conn=db(); out={"agents":rows(conn,"SELECT * FROM agent_identities ORDER BY enrolled_at DESC"),"tokens":rows(conn,"SELECT created_by,asset_hint,created_at,expires_at,used_at FROM agent_enrollment_tokens ORDER BY created_at DESC LIMIT 25")}; conn.close(); return out


@app.post("/api/v1/agents/enroll")
def enroll_agent(payload: AgentEnrollRequest, request: Request) -> dict[str, Any]:
    conn=db(); row=conn.execute("SELECT * FROM agent_enrollment_tokens WHERE token_hash=?",(token_hash(payload.token),)).fetchone()
    if not row: conn.close(); raise HTTPException(status_code=401,detail="Invalid enrollment token")
    item=dict(row)
    if item.get("used_at"): conn.close(); raise HTTPException(status_code=409,detail="Enrollment token already used")
    try:
        exp=datetime.fromisoformat(item["expires_at"].replace("Z","+00:00")); exp=exp if exp.tzinfo else exp.replace(tzinfo=timezone.utc)
        if exp <= datetime.now(timezone.utc): conn.close(); raise HTTPException(status_code=410,detail="Enrollment token expired")
    except HTTPException: raise
    except Exception: conn.close(); raise HTTPException(status_code=400,detail="Enrollment token expiry invalid")
    if item.get("asset_hint") and item["asset_hint"] != payload.asset_id: conn.close(); raise HTTPException(status_code=403,detail="Enrollment token is scoped to a different asset")
    agent_id=f"AGT-{uuid.uuid4().hex[:12].upper()}"
    conn.execute("INSERT OR REPLACE INTO agent_identities(agent_id,asset_id,display_name,status,secret_version,enrolled_at,last_seen) VALUES(?,?,?,?,?,?,?)",(agent_id,payload.asset_id,payload.hostname,"ACTIVE",1,utcnow(),utcnow()))
    conn.execute("UPDATE agent_enrollment_tokens SET used_at=? WHERE token_hash=?",(utcnow(),token_hash(payload.token)))
    security_audit(conn,None,"AGENT_ENROLLED","SUCCESS",f"{payload.asset_id} enrolled as {agent_id}",request_ip(request)); conn.commit(); conn.close()
    return {"agent_id":agent_id,"agent_key":derive_agent_key(agent_id,1),"asset_id":payload.asset_id,"server":f"http://{CONFIG['bind_host']}:{CONFIG['bind_port']}","credential_version":1}


@app.post("/api/v1/agent-enrollment/{agent_id}/rotate")
def rotate_agent_key(agent_id: str, request: Request) -> dict[str, Any]:
    identity=request.state.identity; conn=db(); row=conn.execute("SELECT * FROM agent_identities WHERE agent_id=?",(agent_id,)).fetchone()
    if not row: conn.close(); raise HTTPException(status_code=404,detail="Agent identity not found")
    version=int(row["secret_version"] or 1)+1; conn.execute("UPDATE agent_identities SET secret_version=? WHERE agent_id=?",(version,agent_id)); security_audit(conn,identity["principal_id"],"AGENT_KEY_ROTATED","SUCCESS",agent_id,request_ip(request)); conn.commit(); conn.close(); return {"agent_id":agent_id,"agent_key":derive_agent_key(agent_id,version),"credential_version":version}


@app.get("/api/v1/assets")
def assets() -> list[dict[str, Any]]:
    conn = db(); out = rows(conn, "SELECT * FROM assets ORDER BY CASE WHEN asset_type='CONTROL_SERVER' THEN 0 ELSE 1 END, hostname"); conn.close(); return out


@app.get("/api/v1/assets/{asset_id}")
def asset_detail(asset_id: str) -> dict[str, Any]:
    conn = db(); item = conn.execute("SELECT * FROM assets WHERE asset_id=?", (asset_id,)).fetchone()
    if not item:
        conn.close(); raise HTTPException(status_code=404, detail="Asset not found")
    out = dict(item); out["metadata"] = json.loads(out.pop("metadata_json", "{}") or "{}")
    out["services"] = rows(conn, "SELECT * FROM services WHERE host=? ORDER BY name", (out["hostname"],))
    out["discovered_services"] = rows(conn, "SELECT * FROM discovered_services WHERE asset_id=? ORDER BY status DESC, service_name", (asset_id,))
    out["event_logs"] = rows(conn, "SELECT * FROM event_logs WHERE asset_id=? ORDER BY id DESC LIMIT 25", (asset_id,))
    out["maintenance"] = active_maintenance(conn, asset_id)
    out["commands"] = rows(conn, "SELECT * FROM commands WHERE asset_id=? ORDER BY id DESC LIMIT 10", (asset_id,))
    out["blast_radius"] = blast_radius(conn, asset_id)
    conn.close(); return out


@app.get("/api/v1/telemetry/{asset_id}")
def telemetry_history(asset_id: str, limit: int = Query(default=90, ge=5, le=500)) -> list[dict[str, Any]]:
    conn = db(); out = rows(conn, "SELECT * FROM telemetry_samples WHERE asset_id=? ORDER BY id DESC LIMIT ?", (asset_id, limit)); conn.close(); return list(reversed(out))


@app.get("/api/v1/alert-rules")
def alert_rules() -> list[dict[str, Any]]:
    conn = db(); out = rows(conn, "SELECT * FROM alert_rules ORDER BY id"); conn.close(); return out


class RuleUpdate(BaseModel):
    enabled: bool | None = None
    threshold: float | None = None
    severity: str | None = None


@app.patch("/api/v1/alert-rules/{rule_id}")
def update_rule(rule_id: str, payload: RuleUpdate) -> dict[str, Any]:
    fields, params = [], []
    if payload.enabled is not None: fields.append("enabled=?"); params.append(1 if payload.enabled else 0)
    if payload.threshold is not None: fields.append("threshold=?"); params.append(float(payload.threshold))
    if payload.severity is not None: fields.append("severity=?"); params.append(payload.severity.upper())
    if not fields: return {"status": "unchanged", "rule_id": rule_id}
    conn = db(); params.append(rule_id); cur = conn.execute(f"UPDATE alert_rules SET {', '.join(fields)} WHERE rule_id=?", tuple(params))
    if cur.rowcount == 0: conn.close(); raise HTTPException(status_code=404, detail="Rule not found")
    conn.execute("INSERT INTO events(event_type,source,message,created_at) VALUES(?,?,?,?)", ("configuration", "Alert Engine", f"Alert rule {rule_id} updated", utcnow()))
    conn.commit(); rule = dict(conn.execute("SELECT * FROM alert_rules WHERE rule_id=?", (rule_id,)).fetchone()); conn.close(); return rule


SAFE_COMMANDS = {"PING", "COLLECT_DIAGNOSTICS", "HEALTH_CHECK", "LIST_SERVICES"}
PRIVILEGED_COMMANDS = {
    "START_SERVICE": {"clearance": 3, "approvals": 1, "risk": "ELEVATED"},
    "STOP_SERVICE": {"clearance": 3, "approvals": 1, "risk": "HIGH"},
    "RESTART_SERVICE": {"clearance": 3, "approvals": 1, "risk": "HIGH"},
    "REBOOT_HOST": {"clearance": 4, "approvals": 2, "risk": "CRITICAL"},
    "SHUTDOWN_HOST": {"clearance": 4, "approvals": 2, "risk": "CRITICAL"},
    "ISOLATE_HOST": {"clearance": 4, "approvals": 2, "risk": "EMERGENCY"},
}


class CommandRequest(BaseModel):
    asset_id: str
    action: str
    requested_by: str = ""
    parameters: dict[str, Any] = Field(default_factory=dict)


def command_policy(action: str) -> dict[str, Any]:
    action = action.upper()
    if action in SAFE_COMMANDS:
        return {"clearance": 2, "approvals": 0, "risk": "SAFE"}
    if action in PRIVILEGED_COMMANDS:
        return PRIVILEGED_COMMANDS[action]
    raise HTTPException(status_code=400, detail="Unsupported DPN command")


def finalize_command_signature(conn: sqlite3.Connection, command_id: str) -> str:
    row=conn.execute("SELECT * FROM commands WHERE command_id=?",(command_id,)).fetchone()
    if not row: return ""
    command=dict(row); signature=sign_command_for_asset(conn,command)
    conn.execute("UPDATE commands SET signature=? WHERE command_id=?",(signature,command_id))
    return signature


@app.post("/api/v1/commands")
def queue_command(payload: CommandRequest, request: Request) -> dict[str, Any]:
    identity=request.state.identity; action=payload.action.upper(); policy=command_policy(action)
    needed_perm="commands.safe" if action in SAFE_COMMANDS else "commands.privileged"
    if not has_permission(identity,needed_perm,int(policy["clearance"])):
        raise HTTPException(status_code=403,detail=f"Command requires {needed_perm} and Level {policy['clearance']} clearance")
    cid=f"CMD-{uuid.uuid4().hex[:10].upper()}"; conn=db()
    if not conn.execute("SELECT 1 FROM assets WHERE asset_id=?",(payload.asset_id,)).fetchone(): conn.close(); raise HTTPException(status_code=404,detail="Asset not found")
    status="QUEUED" if int(policy["approvals"])==0 else "PENDING_APPROVAL"
    expires=(datetime.now(timezone.utc)+timedelta(minutes=15)).isoformat()
    conn.execute("INSERT INTO commands(command_id,asset_id,action,status,requested_by,parameters_json,created_at,required_clearance,approval_required,approval_count,expires_at,risk) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",(cid,payload.asset_id,action,status,identity["principal_id"],json.dumps(payload.parameters,sort_keys=True,separators=(",",":")),utcnow(),int(policy["clearance"]),int(policy["approvals"]),0,expires,policy["risk"]))
    if status=="QUEUED": finalize_command_signature(conn,cid)
    conn.execute("INSERT INTO events(event_type,source,message,created_at) VALUES(?,?,?,?)",("command",payload.asset_id,f"Command requested: {action} // {status}",utcnow())); security_audit(conn,identity["principal_id"],"COMMAND_REQUEST",status,f"{cid} {action} -> {payload.asset_id}",request_ip(request)); conn.commit(); item=dict(conn.execute("SELECT * FROM commands WHERE command_id=?",(cid,)).fetchone()); conn.close(); return item


@app.get("/api/v1/commands")
def command_queue(status: str | None = None, limit: int = Query(default=100,ge=1,le=500)) -> list[dict[str,Any]]:
    conn=db(); out=rows(conn,"SELECT * FROM commands WHERE status=? ORDER BY id DESC LIMIT ?",(status.upper(),limit)) if status else rows(conn,"SELECT * FROM commands ORDER BY id DESC LIMIT ?",(limit,));
    for item in out: item["approvals"]=rows(conn,"SELECT * FROM command_approvals WHERE command_id=? ORDER BY created_at",(item["command_id"],))
    conn.close(); return out


@app.post("/api/v1/commands/{command_id}/approve")
def approve_command(command_id: str, request: Request) -> dict[str,Any]:
    identity=request.state.identity; conn=db(); row=conn.execute("SELECT * FROM commands WHERE command_id=?",(command_id,)).fetchone()
    if not row: conn.close(); raise HTTPException(status_code=404,detail="Command not found")
    cmd=dict(row)
    if cmd["status"] not in {"PENDING_APPROVAL","APPROVED_BLOCKED"}: conn.close(); raise HTTPException(status_code=409,detail=f"Command is {cmd['status']}")
    if identity["principal_id"]==cmd["requested_by"]: conn.close(); raise HTTPException(status_code=409,detail="Requester cannot approve their own privileged command")
    if not has_permission(identity,"commands.approve",int(cmd["required_clearance"])): conn.close(); raise HTTPException(status_code=403,detail="Insufficient clearance to approve command")
    try: conn.execute("INSERT INTO command_approvals(command_id,principal_id,decision,created_at) VALUES(?,?,?,?)",(command_id,identity["principal_id"],"APPROVED",utcnow()))
    except sqlite3.IntegrityError: conn.close(); raise HTTPException(status_code=409,detail="You already acted on this command")
    count=conn.execute("SELECT COUNT(*) FROM command_approvals WHERE command_id=? AND decision='APPROVED'",(command_id,)).fetchone()[0]
    status="PENDING_APPROVAL"; approved_at=None
    if count>=int(cmd["approval_required"]):
        approved_at=utcnow()
        if cmd["action"] in PRIVILEGED_COMMANDS and not CONFIG.get("privileged_commands_enabled",False): status="APPROVED_BLOCKED"
        else: status="QUEUED"
    conn.execute("UPDATE commands SET approval_count=?,status=?,approved_at=? WHERE command_id=?",(count,status,approved_at,command_id))
    if status=="QUEUED": finalize_command_signature(conn,command_id)
    security_audit(conn,identity["principal_id"],"COMMAND_APPROVAL","SUCCESS",f"{command_id} -> {status}",request_ip(request)); conn.commit(); item=dict(conn.execute("SELECT * FROM commands WHERE command_id=?",(command_id,)).fetchone()); conn.close(); return item


@app.post("/api/v1/commands/{command_id}/reject")
def reject_command(command_id: str, request: Request) -> dict[str,Any]:
    identity=request.state.identity; conn=db(); row=conn.execute("SELECT * FROM commands WHERE command_id=?",(command_id,)).fetchone()
    if not row: conn.close(); raise HTTPException(status_code=404,detail="Command not found")
    if not has_permission(identity,"commands.approve",int(row["required_clearance"] or 1)): conn.close(); raise HTTPException(status_code=403,detail="Insufficient clearance")
    conn.execute("INSERT OR REPLACE INTO command_approvals(command_id,principal_id,decision,created_at) VALUES(?,?,?,?)",(command_id,identity["principal_id"],"REJECTED",utcnow())); conn.execute("UPDATE commands SET status='REJECTED' WHERE command_id=?",(command_id,)); security_audit(conn,identity["principal_id"],"COMMAND_APPROVAL","REJECTED",command_id,request_ip(request)); conn.commit(); item=dict(conn.execute("SELECT * FROM commands WHERE command_id=?",(command_id,)).fetchone()); conn.close(); return item


@app.get("/api/v1/agents/{asset_id}/commands")
def agent_commands(asset_id: str, x_dpn_agent_key: str | None = Header(default=None), x_dpn_agent_id: str | None = Header(default=None), x_dpn_nonce: str | None = Header(default=None)) -> list[dict[str, Any]]:
    require_agent_key(x_dpn_agent_key,x_dpn_agent_id,x_dpn_nonce,asset_id)
    conn=db(); now=utcnow()
    conn.execute("UPDATE commands SET status='EXPIRED',completed_at=? WHERE asset_id=? AND status='QUEUED' AND expires_at IS NOT NULL AND expires_at<?",(now,asset_id,now))
    candidates=rows(conn,"SELECT command_id FROM commands WHERE asset_id=? AND status='QUEUED' ORDER BY id LIMIT 5",(asset_id,))
    claimed=[]
    for candidate in candidates:
        if conn.execute("UPDATE commands SET status='RUNNING',claimed_at=? WHERE command_id=? AND status='QUEUED'",(now,candidate["command_id"])).rowcount:
            claimed.append(candidate["command_id"])
    out=[]
    if claimed:
        placeholders=",".join("?" for _ in claimed)
        out=rows(conn,f"SELECT * FROM commands WHERE command_id IN ({placeholders}) ORDER BY id",tuple(claimed))
    conn.commit(); conn.close(); return out


class CommandResult(BaseModel):
    status: str = "COMPLETED"
    result: dict[str, Any] = Field(default_factory=dict)


@app.post("/api/v1/agents/commands/{command_id}/complete")
def complete_command(command_id: str, payload: CommandResult, x_dpn_agent_key: str | None = Header(default=None), x_dpn_agent_id: str | None = Header(default=None), x_dpn_nonce: str | None = Header(default=None)) -> dict[str, str]:
    result_status = payload.status.upper()
    if result_status not in {"COMPLETED", "FAILED"}:
        raise HTTPException(status_code=422, detail="Agent command result status must be COMPLETED or FAILED")
    conn=db(); row=conn.execute("SELECT * FROM commands WHERE command_id=?",(command_id,)).fetchone()
    if not row: conn.close(); raise HTTPException(status_code=404,detail="Command not found")
    asset_id=row["asset_id"]; conn.close(); require_agent_key(x_dpn_agent_key,x_dpn_agent_id,x_dpn_nonce,asset_id)
    conn=db(); row=conn.execute("SELECT * FROM commands WHERE command_id=?",(command_id,)).fetchone()
    if row["status"] in {"COMPLETED", "FAILED"}:
        existing=json.loads(row["result_json"] or "{}")
        if row["status"] == result_status and existing == payload.result:
            conn.close(); return {"command_id":command_id,"status":result_status}
        conn.close(); raise HTTPException(status_code=409, detail=f"Command is already {row['status']}")
    if row["status"] != "RUNNING":
        conn.close(); raise HTTPException(status_code=409, detail=f"Command is {row['status']} and cannot be completed")
    conn.execute("UPDATE commands SET status=?,result_json=?,completed_at=? WHERE command_id=? AND status='RUNNING'",(result_status,json.dumps(payload.result),utcnow(),command_id))
    conn.execute("INSERT INTO events(event_type,source,message,created_at) VALUES(?,?,?,?)",("command",asset_id,f"Command {command_id} returned {result_status}",utcnow())); conn.commit(); conn.close(); return {"command_id":command_id,"status":result_status}


class MaintenanceRequest(BaseModel):
    target_type: str = "ASSET"
    target_id: str
    title: str = "Planned Maintenance"
    reason: str = ""
    duration_minutes: int = Field(default=60, ge=5, le=10080)
    starts_at: str | None = None
    created_by: str = "DPN Operations"

@app.get("/api/v1/maintenance")
def maintenance_windows() -> list[dict[str, Any]]:
    conn=db(); out=rows(conn,"SELECT * FROM maintenance_windows ORDER BY starts_at DESC"); conn.close(); return out

@app.post("/api/v1/maintenance")
def create_maintenance(payload: MaintenanceRequest) -> dict[str, Any]:
    try:
        start = datetime.fromisoformat(payload.starts_at.replace("Z","+00:00")) if payload.starts_at else datetime.now(timezone.utc)
    except (TypeError, ValueError):
        raise HTTPException(status_code=422, detail="starts_at must be an ISO-8601 timestamp")
    if start.tzinfo is None: start=start.replace(tzinfo=timezone.utc)
    end = start + timedelta(minutes=payload.duration_minutes)
    mid=f"MW-{uuid.uuid4().hex[:8].upper()}"
    status="ACTIVE" if start <= datetime.now(timezone.utc) < end else "SCHEDULED"
    conn=db(); conn.execute("INSERT INTO maintenance_windows(maintenance_id,target_type,target_id,title,reason,status,starts_at,ends_at,created_by,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",(mid,payload.target_type.upper(),payload.target_id,payload.title,payload.reason,status,start.isoformat(),end.isoformat(),payload.created_by,utcnow())); conn.execute("INSERT INTO events(event_type,source,message,created_at) VALUES(?,?,?,?)",("maintenance",payload.target_id,f"Maintenance window created: {payload.title}",utcnow())); conn.commit(); item=dict(conn.execute("SELECT * FROM maintenance_windows WHERE maintenance_id=?",(mid,)).fetchone()); conn.close(); return item

@app.post("/api/v1/maintenance/{maintenance_id}/close")
def close_maintenance(maintenance_id: str) -> dict[str,str]:
    conn=db(); cur=conn.execute("UPDATE maintenance_windows SET status='COMPLETED', ends_at=? WHERE maintenance_id=?",(utcnow(),maintenance_id));
    if cur.rowcount==0: conn.close(); raise HTTPException(status_code=404,detail="Maintenance window not found")
    conn.commit(); conn.close(); return {"maintenance_id":maintenance_id,"status":"COMPLETED"}

class DiscoveryService(BaseModel):
    name: str
    display_name: str = ""
    status: str = "UNKNOWN"
    start_type: str = ""
    pid: int = 0

class DiscoveryPayload(BaseModel):
    asset_id: str
    services: list[DiscoveryService] = Field(default_factory=list)

@app.post("/api/v1/agents/discovery")
def agent_discovery(payload: DiscoveryPayload, x_dpn_agent_key: str | None = Header(default=None), x_dpn_agent_id: str | None = Header(default=None), x_dpn_nonce: str | None = Header(default=None)) -> dict[str,Any]:
    require_agent_key(x_dpn_agent_key, x_dpn_agent_id, x_dpn_nonce, payload.asset_id); conn=db(); now=utcnow()
    for svc in payload.services[:1000]:
        conn.execute("INSERT INTO discovered_services(asset_id,service_name,display_name,status,start_type,pid,observed_at) VALUES(?,?,?,?,?,?,?) ON CONFLICT(asset_id,service_name) DO UPDATE SET display_name=excluded.display_name,status=excluded.status,start_type=excluded.start_type,pid=excluded.pid,observed_at=excluded.observed_at",(payload.asset_id,svc.name,svc.display_name,svc.status.upper(),svc.start_type,svc.pid,now))
    conn.execute("INSERT INTO events(event_type,source,message,created_at) VALUES(?,?,?,?)",("discovery",payload.asset_id,f"Service discovery updated: {len(payload.services)} service(s)",now)); conn.commit(); conn.close(); return {"status":"accepted","services":len(payload.services)}

class EventLogItem(BaseModel):
    event_key: str
    channel: str = "System"
    provider: str = ""
    event_id: int = 0
    level: str = "INFORMATION"
    message: str
    occurred_at: str

class EventLogBatch(BaseModel):
    asset_id: str
    events: list[EventLogItem] = Field(default_factory=list)

@app.post("/api/v1/agents/events")
def agent_events(payload: EventLogBatch, x_dpn_agent_key: str | None = Header(default=None), x_dpn_agent_id: str | None = Header(default=None), x_dpn_nonce: str | None = Header(default=None)) -> dict[str,Any]:
    require_agent_key(x_dpn_agent_key, x_dpn_agent_id, x_dpn_nonce, payload.asset_id); conn=db(); inserted=0
    for e in payload.events[:250]:
        cur=conn.execute("INSERT OR IGNORE INTO event_logs(event_key,asset_id,channel,provider,event_id,level,message,occurred_at,ingested_at) VALUES(?,?,?,?,?,?,?,?,?)",(e.event_key,payload.asset_id,e.channel,e.provider,e.event_id,e.level.upper(),e.message[:4000],e.occurred_at,utcnow())); inserted += cur.rowcount
        if cur.rowcount and e.level.upper() in {"CRITICAL","ERROR"}:
            create_alert(conn,"HIGH" if e.level.upper()=="ERROR" else "CRITICAL",f"Windows {e.level.title()} Event {e.event_id}",f"{payload.asset_id}::{e.provider}",e.message[:700],payload.asset_id)
    if inserted: conn.execute("INSERT INTO events(event_type,source,message,created_at) VALUES(?,?,?,?)",("eventlog",payload.asset_id,f"Ingested {inserted} Windows event record(s)",utcnow()))
    conn.commit(); conn.close(); return {"status":"accepted","inserted":inserted}

@app.get("/api/v1/event-logs")
def event_logs(asset_id: str | None = None, limit: int = Query(default=100, ge=1, le=1000)) -> list[dict[str,Any]]:
    conn=db(); out=rows(conn,"SELECT * FROM event_logs WHERE asset_id=? ORDER BY id DESC LIMIT ?",(asset_id,limit)) if asset_id else rows(conn,"SELECT * FROM event_logs ORDER BY id DESC LIMIT ?",(limit,)); conn.close(); return out

@app.get("/api/v1/blast-radius/{asset_id}")
def asset_blast_radius(asset_id: str) -> dict[str,Any]:
    conn=db(); out=blast_radius(conn,asset_id); conn.close(); return out

@app.get("/api/v1/incidents/{incident_id}")
def incident_detail(incident_id: str) -> dict[str,Any]:
    conn=db(); row=conn.execute("SELECT * FROM incidents WHERE incident_id=?",(incident_id,)).fetchone()
    if not row: conn.close(); raise HTTPException(status_code=404,detail="Incident not found")
    item=dict(row); item["alerts"]=rows(conn,"SELECT a.* FROM alerts a JOIN incident_alerts ia ON ia.alert_id=a.alert_id WHERE ia.incident_id=? ORDER BY a.id DESC",(incident_id,)); item["timeline"]=rows(conn,"SELECT * FROM incident_events WHERE incident_id=? ORDER BY id",(incident_id,));
    item["responders"]=rows(conn,"SELECT ir.*,p.display_name,c.username FROM incident_responders ir LEFT JOIN principals p ON p.principal_id=ir.principal_id LEFT JOIN credentials c ON c.principal_id=ir.principal_id WHERE ir.incident_id=? ORDER BY ir.joined_at",(incident_id,))
    item["tasks"]=rows(conn,"SELECT * FROM incident_tasks WHERE incident_id=? ORDER BY CASE status WHEN 'OPEN' THEN 0 WHEN 'IN_PROGRESS' THEN 1 ELSE 2 END, id DESC",(incident_id,))
    item["evidence"]=rows(conn,"SELECT * FROM incident_evidence WHERE incident_id=? ORDER BY id DESC",(incident_id,))
    asset_ids=[a.get("asset_id") for a in item["alerts"] if a.get("asset_id")]; radius={"services":[],"service_count":0,"projects":[],"hosts":[],"impact_score":0}
    if asset_ids: radius=blast_radius(conn,asset_ids[0])
    if not radius.get("services"):
        blob=f"{item.get('title','')} {item.get('affected','')} {item.get('summary','')} {item.get('impact','')}".lower()
        for proj in rows(conn,"SELECT * FROM projects ORDER BY id"):
            if proj["name"].lower() in blob:
                svc=conn.execute("SELECT service_id FROM services WHERE project_id=? ORDER BY id LIMIT 1",(proj["project_id"],)).fetchone()
                if svc:
                    radius=blast_radius(conn,service_id=svc["service_id"]); break
    item["blast_radius"]=radius
    hosts=list(dict.fromkeys([h for h in radius.get("hosts",[]) if h]))
    item["commands"]=rows(conn,f"SELECT * FROM commands WHERE asset_id IN ({','.join('?' for _ in hosts)}) ORDER BY id DESC LIMIT 30",tuple(hosts)) if hosts else []
    item["workflow_runs"]=rows(conn,"SELECT r.*,w.name workflow_name FROM workflow_runs r JOIN workflow_definitions w ON w.workflow_id=r.workflow_id WHERE r.context_json LIKE ? OR r.trigger_ref=? ORDER BY r.id DESC LIMIT 30",(f"%{incident_id}%",incident_id))
    conn.close(); return item

class IncidentUpdate(BaseModel):
    status: str | None = None
    commander: str | None = None
    severity: str | None = None
    priority: str | None = None
    owner_team: str | None = None
    summary: str | None = None
    impact: str | None = None
    root_cause: str | None = None
    resolution: str | None = None
    note: str | None = None

@app.patch("/api/v1/incidents/{incident_id}")
def update_incident(incident_id: str, payload: IncidentUpdate) -> dict[str,Any]:
    conn=db(); row=conn.execute("SELECT * FROM incidents WHERE incident_id=?",(incident_id,)).fetchone()
    if not row: conn.close(); raise HTTPException(status_code=404,detail="Incident not found")
    changes=[]; params=[]
    for key in ("commander","priority","owner_team","summary","impact","root_cause","resolution"):
        value=getattr(payload,key)
        if value is not None: changes.append(f"{key}=?"); params.append(value)
    if payload.severity is not None: changes.append("severity=?"); params.append(payload.severity.upper())
    if payload.status is not None:
        status=payload.status.upper(); changes.append("status=?"); params.append(status); changes.append("resolved_at=?"); params.append(utcnow() if status in {"RESOLVED","CLOSED"} else None)
    if changes:
        changes.append("updated_at=?"); params.append(utcnow()); params.append(incident_id); conn.execute(f"UPDATE incidents SET {', '.join(changes)} WHERE incident_id=?",tuple(params))
        conn.execute("INSERT INTO incident_events(incident_id,event_type,message,created_at) VALUES(?,?,?,?)",(incident_id,"UPDATED","Incident command fields updated",utcnow()))
    if payload.note: conn.execute("INSERT INTO incident_events(incident_id,event_type,message,created_at) VALUES(?,?,?,?)",(incident_id,"NOTE",payload.note,utcnow()))
    conn.commit(); item=dict(conn.execute("SELECT * FROM incidents WHERE incident_id=?",(incident_id,)).fetchone()); conn.close(); return item

class IncidentResponderRequest(BaseModel):
    principal_id: str
    responder_role: str = "RESPONDER"

class IncidentTaskCreate(BaseModel):
    title: str = Field(min_length=2,max_length=240)
    priority: str = "NORMAL"
    assigned_to: str = ""
    due_at: str | None = None

class IncidentTaskUpdate(BaseModel):
    title: str | None = None
    priority: str | None = None
    assigned_to: str | None = None
    status: str | None = None
    due_at: str | None = None

class IncidentEvidenceCreate(BaseModel):
    evidence_type: str = "NOTE"
    title: str = Field(min_length=2,max_length=180)
    detail: str = ""
    source_ref: str = ""

@app.post("/api/v1/incidents/{incident_id}/responders")
def add_incident_responder(incident_id: str, payload: IncidentResponderRequest, request: Request) -> dict[str,Any]:
    conn=db()
    if not conn.execute("SELECT 1 FROM incidents WHERE incident_id=?",(incident_id,)).fetchone(): conn.close(); raise HTTPException(status_code=404,detail="Incident not found")
    if not conn.execute("SELECT 1 FROM principals WHERE principal_id=?",(payload.principal_id,)).fetchone(): conn.close(); raise HTTPException(status_code=404,detail="Principal not found")
    conn.execute("INSERT INTO incident_responders(incident_id,principal_id,responder_role,status,joined_at) VALUES(?,?,?,?,?) ON CONFLICT(incident_id,principal_id) DO UPDATE SET responder_role=excluded.responder_role,status='ACTIVE'",(incident_id,payload.principal_id,payload.responder_role.upper(),"ACTIVE",utcnow()))
    conn.execute("INSERT INTO incident_events(incident_id,event_type,message,created_at) VALUES(?,?,?,?)",(incident_id,"RESPONDER",f"{payload.principal_id} joined as {payload.responder_role.upper()}",utcnow())); conn.commit(); out=dict(conn.execute("SELECT * FROM incident_responders WHERE incident_id=? AND principal_id=?",(incident_id,payload.principal_id)).fetchone()); conn.close(); return out

@app.delete("/api/v1/incidents/{incident_id}/responders/{principal_id}")
def remove_incident_responder(incident_id: str, principal_id: str) -> dict[str,str]:
    conn=db(); conn.execute("DELETE FROM incident_responders WHERE incident_id=? AND principal_id=?",(incident_id,principal_id)); conn.execute("INSERT INTO incident_events(incident_id,event_type,message,created_at) VALUES(?,?,?,?)",(incident_id,"RESPONDER",f"{principal_id} removed from response team",utcnow())); conn.commit(); conn.close(); return {"status":"removed"}

@app.post("/api/v1/incidents/{incident_id}/tasks")
def create_incident_task(incident_id: str, payload: IncidentTaskCreate) -> dict[str,Any]:
    tid=f"TASK-{uuid.uuid4().hex[:8].upper()}"; conn=db()
    if not conn.execute("SELECT 1 FROM incidents WHERE incident_id=?",(incident_id,)).fetchone(): conn.close(); raise HTTPException(status_code=404,detail="Incident not found")
    conn.execute("INSERT INTO incident_tasks(task_id,incident_id,title,priority,status,assigned_to,due_at,created_at) VALUES(?,?,?,?,?,?,?,?)",(tid,incident_id,payload.title,payload.priority.upper(),"OPEN",payload.assigned_to,payload.due_at,utcnow())); conn.execute("INSERT INTO incident_events(incident_id,event_type,message,created_at) VALUES(?,?,?,?)",(incident_id,"TASK",f"Task created: {payload.title}",utcnow())); conn.commit(); out=dict(conn.execute("SELECT * FROM incident_tasks WHERE task_id=?",(tid,)).fetchone()); conn.close(); return out

@app.patch("/api/v1/incidents/{incident_id}/tasks/{task_id}")
def update_incident_task(incident_id: str, task_id: str, payload: IncidentTaskUpdate) -> dict[str,Any]:
    fields=[]; params=[]
    for key in ("title","assigned_to","due_at"):
        value=getattr(payload,key)
        if value is not None: fields.append(f"{key}=?"); params.append(value)
    if payload.priority is not None: fields.append("priority=?"); params.append(payload.priority.upper())
    if payload.status is not None:
        status=payload.status.upper(); fields.append("status=?"); params.append(status); fields.append("completed_at=?"); params.append(utcnow() if status in {"DONE","COMPLETED","CANCELLED"} else None)
    if not fields: raise HTTPException(status_code=400,detail="No task fields supplied")
    params.extend([task_id,incident_id]); conn=db(); cur=conn.execute(f"UPDATE incident_tasks SET {', '.join(fields)} WHERE task_id=? AND incident_id=?",tuple(params))
    if not cur.rowcount: conn.close(); raise HTTPException(status_code=404,detail="Task not found")
    conn.execute("INSERT INTO incident_events(incident_id,event_type,message,created_at) VALUES(?,?,?,?)",(incident_id,"TASK",f"Task {task_id} updated",utcnow())); conn.commit(); out=dict(conn.execute("SELECT * FROM incident_tasks WHERE task_id=?",(task_id,)).fetchone()); conn.close(); return out

@app.post("/api/v1/incidents/{incident_id}/evidence")
def add_incident_evidence(incident_id: str, payload: IncidentEvidenceCreate, request: Request) -> dict[str,Any]:
    eid=f"EVD-{uuid.uuid4().hex[:8].upper()}"; conn=db()
    if not conn.execute("SELECT 1 FROM incidents WHERE incident_id=?",(incident_id,)).fetchone(): conn.close(); raise HTTPException(status_code=404,detail="Incident not found")
    conn.execute("INSERT INTO incident_evidence(evidence_id,incident_id,evidence_type,title,detail,source_ref,created_by,created_at) VALUES(?,?,?,?,?,?,?,?)",(eid,incident_id,payload.evidence_type.upper(),payload.title,payload.detail,payload.source_ref,request.state.identity["principal_id"],utcnow())); conn.execute("INSERT INTO incident_events(incident_id,event_type,message,created_at) VALUES(?,?,?,?)",(incident_id,"EVIDENCE",f"Evidence attached: {payload.title}",utcnow())); conn.commit(); out=dict(conn.execute("SELECT * FROM incident_evidence WHERE evidence_id=?",(eid,)).fetchone()); conn.close(); return out

class RouteUpdate(BaseModel):
    enabled: bool | None = None
    minimum_severity: str | None = None
    config: dict[str,Any] | None = None

@app.patch("/api/v1/notification-routes/{route_id}")
def update_notification_route(route_id: str, payload: RouteUpdate) -> dict[str,Any]:
    fields=[]; params=[]
    if payload.enabled is not None: fields.append("enabled=?"); params.append(1 if payload.enabled else 0)
    if payload.minimum_severity is not None: fields.append("minimum_severity=?"); params.append(payload.minimum_severity.upper())
    if payload.config is not None: fields.append("config_json=?"); params.append(json.dumps(payload.config))
    if not fields: return {"route_id":route_id,"status":"unchanged"}
    params.append(route_id); conn=db(); cur=conn.execute(f"UPDATE notification_routes SET {', '.join(fields)} WHERE route_id=?",tuple(params))
    if cur.rowcount==0: conn.close(); raise HTTPException(status_code=404,detail="Route not found")
    conn.commit(); item=dict(conn.execute("SELECT * FROM notification_routes WHERE route_id=?",(route_id,)).fetchone()); conn.close(); return item

@app.get("/api/v1/identity")
def identity_overview(request: Request) -> dict[str,Any]:
    conn=db(); principals=rows(conn,"SELECT p.*,c.username,c.mfa_enabled,c.last_login_at,c.locked_until,c.failed_attempts,GROUP_CONCAT(DISTINCT pr.role_id) roles,GROUP_CONCAT(DISTINCT gm.group_id) groups FROM principals p LEFT JOIN credentials c ON c.principal_id=p.principal_id LEFT JOIN principal_roles pr ON pr.principal_id=p.principal_id LEFT JOIN identity_group_members gm ON gm.principal_id=p.principal_id GROUP BY p.principal_id ORDER BY p.id"); roles_out=rows(conn,"SELECT * FROM roles ORDER BY clearance DESC"); agents=rows(conn,"SELECT * FROM agent_identities ORDER BY enrolled_at DESC"); pending=rows(conn,"SELECT * FROM commands WHERE status IN ('PENDING_APPROVAL','APPROVED_BLOCKED') ORDER BY id DESC LIMIT 50"); audit=rows(conn,"SELECT * FROM security_audit ORDER BY id DESC LIMIT 60"); sessions=rows(conn,"SELECT s.session_id,s.principal_id,p.display_name,c.username,s.created_at,s.expires_at,s.last_seen,s.ip_address,s.user_agent,s.revoked FROM sessions s JOIN principals p ON p.principal_id=s.principal_id LEFT JOIN credentials c ON c.principal_id=s.principal_id WHERE s.revoked=0 ORDER BY s.last_seen DESC LIMIT 60"); groups=rows(conn,"SELECT g.*,GROUP_CONCAT(DISTINCT gm.principal_id) member_ids,GROUP_CONCAT(DISTINCT gr.role_id) role_ids FROM identity_groups g LEFT JOIN identity_group_members gm ON gm.group_id=g.group_id LEFT JOIN identity_group_roles gr ON gr.group_id=g.group_id GROUP BY g.group_id ORDER BY g.name"); clients=rows(conn,"SELECT * FROM identity_clients ORDER BY name"); posture=zero_trust_posture(conn); conn.close(); return {"principals":principals,"roles":roles_out,"groups":groups,"clients":clients,"authentication_enforced":True,"phase":"UNIFIED_IDENTITY_FOUNDATION","issuer":CONFIG.get("identity_issuer","dpn://identity"),"current_identity":request.state.identity,"agents":agents,"pending_commands":pending,"audit":audit,"sessions":sessions,"posture":posture,"privileged_commands_enabled":bool(CONFIG.get("privileged_commands_enabled",False)),"legacy_agent_key_enabled":bool(CONFIG.get("legacy_agent_key_enabled",True))}


class PrincipalCreateRequest(BaseModel):
    username: str = Field(min_length=3,max_length=64)
    display_name: str = Field(min_length=2,max_length=120)
    password: str = Field(min_length=12,max_length=256)
    role_ids: list[str] = Field(default_factory=lambda:["ROLE-OBSERVER"])


class PrincipalRoleUpdate(BaseModel):
    role_ids: list[str]


class PrincipalStatusUpdate(BaseModel):
    status: str

class PrincipalUpdateRequest(BaseModel):
    display_name: str | None = None
    username: str | None = None
    email: str | None = None
    title: str | None = None
    department: str | None = None
    status: str | None = None
    role_ids: list[str] | None = None

class PrincipalResetPassword(BaseModel):
    new_password: str = Field(min_length=12,max_length=256)
    must_change: bool = True

class RoleUpdateRequest(BaseModel):
    name: str | None = None
    clearance: int | None = Field(default=None,ge=1,le=4)
    permissions: list[str] | None = None

class GroupCreateRequest(BaseModel):
    name: str = Field(min_length=2,max_length=120)
    description: str = ""
    role_ids: list[str] = Field(default_factory=list)
    member_ids: list[str] = Field(default_factory=list)

class GroupUpdateRequest(BaseModel):
    name: str | None = None
    description: str | None = None
    status: str | None = None
    role_ids: list[str] | None = None
    member_ids: list[str] | None = None

class IdentityClientCreate(BaseModel):
    name: str = Field(min_length=2,max_length=120)
    project_id: str = ""
    client_type: str = "CONFIDENTIAL"
    scopes: list[str] = Field(default_factory=lambda:["identity.read"])
    redirect_uris: list[str] = Field(default_factory=list)

class IdentityClientUpdate(BaseModel):
    name: str | None = None
    status: str | None = None
    scopes: list[str] | None = None
    redirect_uris: list[str] | None = None
    project_id: str | None = None


class PasswordChangeRequest(BaseModel):
    current_password: str
    new_password: str = Field(min_length=12,max_length=256)

class SelfProfileUpdate(BaseModel):
    display_name: str | None = Field(default=None,min_length=1,max_length=120)
    username: str | None = Field(default=None,min_length=2,max_length=120)
    email: str | None = Field(default=None,max_length=240)
    title: str | None = Field(default=None,max_length=160)
    department: str | None = Field(default=None,max_length=160)


@app.post("/api/v1/identity/principals")
def create_principal(payload: PrincipalCreateRequest, request: Request) -> dict[str,Any]:
    identity=request.state.identity; conn=db()
    for rid in payload.role_ids:
        if not conn.execute("SELECT 1 FROM roles WHERE role_id=?",(rid,)).fetchone(): conn.close(); raise HTTPException(status_code=400,detail=f"Unknown role {rid}")
    pid=f"USR-{uuid.uuid4().hex[:10].upper()}"; salt,digest=password_digest(payload.password)
    try:
        conn.execute("INSERT INTO principals(principal_id,display_name,principal_type,status,created_at,must_change_password) VALUES(?,?,?,?,?,1)",(pid,payload.display_name,"USER","ACTIVE",utcnow()))
        conn.execute("INSERT INTO credentials(principal_id,username,password_salt,password_hash,password_changed_at) VALUES(?,?,?,?,?)",(pid,payload.username.lower().strip(),salt,digest,utcnow()))
        for rid in payload.role_ids: conn.execute("INSERT INTO principal_roles(principal_id,role_id) VALUES(?,?)",(pid,rid))
    except sqlite3.IntegrityError:
        conn.rollback(); conn.close(); raise HTTPException(status_code=409,detail="Username already exists")
    security_audit(conn,identity["principal_id"],"IDENTITY_CREATED","SUCCESS",f"{pid} / {payload.username}",request_ip(request)); conn.commit(); item=dict(conn.execute("SELECT p.*,c.username,c.mfa_enabled FROM principals p JOIN credentials c ON c.principal_id=p.principal_id WHERE p.principal_id=?",(pid,)).fetchone()); conn.close(); return item


@app.patch("/api/v1/identity/principals/{principal_id}/roles")
def update_principal_roles(principal_id: str, payload: PrincipalRoleUpdate, request: Request) -> dict[str,Any]:
    identity=request.state.identity; conn=db()
    if not conn.execute("SELECT 1 FROM principals WHERE principal_id=?",(principal_id,)).fetchone(): conn.close(); raise HTTPException(status_code=404,detail="Principal not found")
    for rid in payload.role_ids:
        if not conn.execute("SELECT 1 FROM roles WHERE role_id=?",(rid,)).fetchone(): conn.close(); raise HTTPException(status_code=400,detail=f"Unknown role {rid}")
    conn.execute("DELETE FROM principal_roles WHERE principal_id=?",(principal_id,))
    for rid in payload.role_ids: conn.execute("INSERT INTO principal_roles(principal_id,role_id) VALUES(?,?)",(principal_id,rid))
    ensure_active_identity_admin(conn)
    security_audit(conn,identity["principal_id"],"IDENTITY_ROLES_CHANGED","SUCCESS",f"{principal_id}: {','.join(payload.role_ids)}",request_ip(request)); conn.commit(); perms,clearance,roles_out=permissions_for_principal(conn,principal_id); conn.close(); return {"principal_id":principal_id,"roles":roles_out,"clearance":clearance,"permissions":perms}


@app.patch("/api/v1/identity/principals/{principal_id}/status")
def update_principal_status(principal_id: str, payload: PrincipalStatusUpdate, request: Request) -> dict[str,str]:
    identity=request.state.identity; status=payload.status.upper()
    if status not in {"ACTIVE","DISABLED"}: raise HTTPException(status_code=400,detail="Status must be ACTIVE or DISABLED")
    if principal_id==identity["principal_id"] and status=="DISABLED": raise HTTPException(status_code=409,detail="Cannot disable your active identity")
    conn=db(); cur=conn.execute("UPDATE principals SET status=? WHERE principal_id=?",(status,principal_id))
    if not cur.rowcount: conn.close(); raise HTTPException(status_code=404,detail="Principal not found")
    if status=="DISABLED": conn.execute("UPDATE sessions SET revoked=1 WHERE principal_id=?",(principal_id,))
    ensure_active_identity_admin(conn)
    security_audit(conn,identity["principal_id"],"IDENTITY_STATUS_CHANGED","SUCCESS",f"{principal_id} -> {status}",request_ip(request)); conn.commit(); conn.close(); return {"principal_id":principal_id,"status":status}


@app.patch("/api/v1/identity/principals/{principal_id}")
def update_principal(principal_id: str, payload: PrincipalUpdateRequest, request: Request) -> dict[str,Any]:
    identity=request.state.identity; conn=db()
    if not conn.execute("SELECT 1 FROM principals WHERE principal_id=?",(principal_id,)).fetchone(): conn.close(); raise HTTPException(status_code=404,detail="Principal not found")
    fields=[]; params=[]
    for key in ("display_name","email","title","department"):
        value=getattr(payload,key)
        if value is not None: fields.append(f"{key}=?"); params.append(value)
    if payload.status is not None:
        status=payload.status.upper()
        if status not in {"ACTIVE","DISABLED"}: conn.close(); raise HTTPException(status_code=400,detail="Invalid identity status")
        if principal_id==identity["principal_id"] and status=="DISABLED": conn.close(); raise HTTPException(status_code=409,detail="Cannot disable your active identity")
        fields.append("status=?"); params.append(status)
    if fields:
        fields.append("updated_at=?"); params.append(utcnow()); params.append(principal_id); conn.execute(f"UPDATE principals SET {', '.join(fields)} WHERE principal_id=?",tuple(params))
    if payload.username is not None:
        try: conn.execute("UPDATE credentials SET username=? WHERE principal_id=?",(payload.username.lower().strip(),principal_id))
        except sqlite3.IntegrityError: conn.rollback(); conn.close(); raise HTTPException(status_code=409,detail="Username already exists")
    if payload.role_ids is not None:
        for rid in payload.role_ids:
            if not conn.execute("SELECT 1 FROM roles WHERE role_id=?",(rid,)).fetchone(): conn.close(); raise HTTPException(status_code=400,detail=f"Unknown role {rid}")
        conn.execute("DELETE FROM principal_roles WHERE principal_id=?",(principal_id,))
        for rid in payload.role_ids: conn.execute("INSERT INTO principal_roles(principal_id,role_id) VALUES(?,?)",(principal_id,rid))
    if payload.role_ids is not None or payload.status is not None: ensure_active_identity_admin(conn)
    security_audit(conn,identity["principal_id"],"IDENTITY_UPDATED","SUCCESS",principal_id,request_ip(request)); conn.commit(); out=dict(conn.execute("SELECT p.*,c.username,c.mfa_enabled,c.last_login_at FROM principals p LEFT JOIN credentials c ON c.principal_id=p.principal_id WHERE p.principal_id=?",(principal_id,)).fetchone()); conn.close(); return out

@app.post("/api/v1/identity/principals/{principal_id}/reset-password")
def reset_principal_password(principal_id: str, payload: PrincipalResetPassword, request: Request) -> dict[str,str]:
    salt,digest=password_digest(payload.new_password); conn=db(); cur=conn.execute("UPDATE credentials SET password_salt=?,password_hash=?,password_changed_at=?,failed_attempts=0,locked_until=NULL WHERE principal_id=?",(salt,digest,utcnow(),principal_id))
    if not cur.rowcount: conn.close(); raise HTTPException(status_code=404,detail="Principal credential not found")
    conn.execute("UPDATE principals SET must_change_password=?,updated_at=? WHERE principal_id=?",(1 if payload.must_change else 0,utcnow(),principal_id)); conn.execute("UPDATE sessions SET revoked=1 WHERE principal_id=?",(principal_id,)); security_audit(conn,request.state.identity["principal_id"],"PASSWORD_RESET","SUCCESS",principal_id,request_ip(request)); conn.commit(); conn.close(); return {"status":"reset"}

@app.post("/api/v1/identity/principals/{principal_id}/reset-mfa")
def reset_principal_mfa(principal_id: str, request: Request) -> dict[str,str]:
    if principal_id==request.state.identity["principal_id"]: raise HTTPException(status_code=409,detail="Use the operator MFA flow for your current identity")
    conn=db(); cur=conn.execute("UPDATE credentials SET mfa_enabled=0,mfa_secret='' WHERE principal_id=?",(principal_id,))
    if not cur.rowcount: conn.close(); raise HTTPException(status_code=404,detail="Principal credential not found")
    conn.execute("DELETE FROM recovery_codes WHERE principal_id=?",(principal_id,)); conn.execute("UPDATE sessions SET revoked=1 WHERE principal_id=?",(principal_id,)); security_audit(conn,request.state.identity["principal_id"],"MFA_RESET","SUCCESS",principal_id,request_ip(request)); conn.commit(); conn.close(); return {"status":"reset"}

@app.post("/api/v1/identity/principals/{principal_id}/revoke-sessions")
def revoke_principal_sessions(principal_id: str, request: Request) -> dict[str,Any]:
    if principal_id==request.state.identity["principal_id"]: raise HTTPException(status_code=409,detail="Use logout for the current session")
    conn=db(); cur=conn.execute("UPDATE sessions SET revoked=1 WHERE principal_id=? AND revoked=0",(principal_id,)); security_audit(conn,request.state.identity["principal_id"],"SESSIONS_REVOKED","SUCCESS",f"{principal_id} // {cur.rowcount}",request_ip(request)); conn.commit(); conn.close(); return {"principal_id":principal_id,"revoked":cur.rowcount}

@app.post("/api/v1/identity/sessions/{session_id}/revoke")
def revoke_session(session_id: str, request: Request) -> dict[str,str]:
    if session_id==request.state.identity.get("session_id"): raise HTTPException(status_code=409,detail="Use logout to close the current session")
    conn=db(); cur=conn.execute("UPDATE sessions SET revoked=1 WHERE session_id=?",(session_id,));
    if not cur.rowcount: conn.close(); raise HTTPException(status_code=404,detail="Session not found")
    security_audit(conn,request.state.identity["principal_id"],"SESSION_REVOKED","SUCCESS",session_id,request_ip(request)); conn.commit(); conn.close(); return {"status":"revoked"}

@app.patch("/api/v1/identity/roles/{role_id}")
def update_role(role_id: str, payload: RoleUpdateRequest, request: Request) -> dict[str,Any]:
    conn=db(); row=conn.execute("SELECT * FROM roles WHERE role_id=?",(role_id,)).fetchone()
    if not row: conn.close(); raise HTTPException(status_code=404,detail="Role not found")
    fields=[]; params=[]
    if payload.name is not None: fields.append("name=?"); params.append(payload.name)
    if payload.clearance is not None:
        if role_id=="ROLE-EXEC" and payload.clearance<4: conn.close(); raise HTTPException(status_code=409,detail="Executive role must remain Level 4")
        fields.append("clearance=?"); params.append(payload.clearance)
    if payload.permissions is not None: fields.append("permissions_json=?"); params.append(json.dumps(sorted(set(payload.permissions))))
    if fields: params.append(role_id); conn.execute(f"UPDATE roles SET {', '.join(fields)} WHERE role_id=?",tuple(params))
    if fields: ensure_active_identity_admin(conn)
    security_audit(conn,request.state.identity["principal_id"],"ROLE_UPDATED","SUCCESS",role_id,request_ip(request)); conn.commit(); out=dict(conn.execute("SELECT * FROM roles WHERE role_id=?",(role_id,)).fetchone()); conn.close(); return out

@app.post("/api/v1/identity/groups")
def create_identity_group(payload: GroupCreateRequest, request: Request) -> dict[str,Any]:
    gid=f"GRP-{uuid.uuid4().hex[:8].upper()}"; conn=db(); conn.execute("INSERT INTO identity_groups(group_id,name,description,status,created_at) VALUES(?,?,?,?,?)",(gid,payload.name,payload.description,"ACTIVE",utcnow()))
    for rid in payload.role_ids: conn.execute("INSERT OR IGNORE INTO identity_group_roles(group_id,role_id) VALUES(?,?)",(gid,rid))
    for pid in payload.member_ids: conn.execute("INSERT OR IGNORE INTO identity_group_members(group_id,principal_id) VALUES(?,?)",(gid,pid))
    security_audit(conn,request.state.identity["principal_id"],"GROUP_CREATED","SUCCESS",gid,request_ip(request)); conn.commit(); out=dict(conn.execute("SELECT * FROM identity_groups WHERE group_id=?",(gid,)).fetchone()); conn.close(); return out

@app.patch("/api/v1/identity/groups/{group_id}")
def update_identity_group(group_id: str, payload: GroupUpdateRequest, request: Request) -> dict[str,Any]:
    conn=db(); row=conn.execute("SELECT * FROM identity_groups WHERE group_id=?",(group_id,)).fetchone()
    if not row: conn.close(); raise HTTPException(status_code=404,detail="Group not found")
    fields=[];params=[]
    for key in ("name","description"):
        value=getattr(payload,key)
        if value is not None: fields.append(f"{key}=?");params.append(value)
    if payload.status is not None: fields.append("status=?");params.append(payload.status.upper())
    if fields: params.append(group_id);conn.execute(f"UPDATE identity_groups SET {', '.join(fields)} WHERE group_id=?",tuple(params))
    if payload.role_ids is not None:
        conn.execute("DELETE FROM identity_group_roles WHERE group_id=?",(group_id,)); [conn.execute("INSERT INTO identity_group_roles(group_id,role_id) VALUES(?,?)",(group_id,rid)) for rid in payload.role_ids]
    if payload.member_ids is not None:
        conn.execute("DELETE FROM identity_group_members WHERE group_id=?",(group_id,)); [conn.execute("INSERT INTO identity_group_members(group_id,principal_id) VALUES(?,?)",(group_id,pid)) for pid in payload.member_ids]
    if payload.role_ids is not None or payload.member_ids is not None or payload.status is not None: ensure_active_identity_admin(conn)
    security_audit(conn,request.state.identity["principal_id"],"GROUP_UPDATED","SUCCESS",group_id,request_ip(request));conn.commit();out=dict(conn.execute("SELECT * FROM identity_groups WHERE group_id=?",(group_id,)).fetchone());conn.close();return out

@app.post("/api/v1/identity/clients")
def create_identity_client(payload: IdentityClientCreate, request: Request) -> dict[str,Any]:
    cid=f"CLIENT-{uuid.uuid4().hex[:8].upper()}"; conn=db(); conn.execute("INSERT INTO identity_clients(client_id,name,client_type,status,scopes_json,redirect_uris_json,secret_version,project_id,created_at) VALUES(?,?,?,?,?,?,?,?,?)",(cid,payload.name,payload.client_type.upper(),"ACTIVE",json.dumps(payload.scopes),json.dumps(payload.redirect_uris),1,payload.project_id,utcnow())); security_audit(conn,request.state.identity["principal_id"],"IDENTITY_CLIENT_CREATED","SUCCESS",cid,request_ip(request));conn.commit();out=dict(conn.execute("SELECT * FROM identity_clients WHERE client_id=?",(cid,)).fetchone());out["client_secret"]=identity_client_secret(cid,1);conn.close();return out

@app.patch("/api/v1/identity/clients/{client_id}")
def update_identity_client(client_id: str, payload: IdentityClientUpdate, request: Request) -> dict[str,Any]:
    conn=db(); row=conn.execute("SELECT * FROM identity_clients WHERE client_id=?",(client_id,)).fetchone()
    if not row: conn.close(); raise HTTPException(status_code=404,detail="Identity client not found")
    fields=[];params=[]
    for key in ("name","project_id"):
        value=getattr(payload,key)
        if value is not None:fields.append(f"{key}=?");params.append(value)
    if payload.status is not None:fields.append("status=?");params.append(payload.status.upper())
    if payload.scopes is not None:fields.append("scopes_json=?");params.append(json.dumps(payload.scopes))
    if payload.redirect_uris is not None:fields.append("redirect_uris_json=?");params.append(json.dumps(payload.redirect_uris))
    if fields:params.append(client_id);conn.execute(f"UPDATE identity_clients SET {', '.join(fields)} WHERE client_id=?",tuple(params))
    security_audit(conn,request.state.identity["principal_id"],"IDENTITY_CLIENT_UPDATED","SUCCESS",client_id,request_ip(request));conn.commit();out=dict(conn.execute("SELECT * FROM identity_clients WHERE client_id=?",(client_id,)).fetchone());conn.close();return out

@app.post("/api/v1/identity/clients/{client_id}/rotate")
def rotate_identity_client(client_id: str, request: Request) -> dict[str,Any]:
    conn=db(); row=conn.execute("SELECT * FROM identity_clients WHERE client_id=?",(client_id,)).fetchone()
    if not row:conn.close();raise HTTPException(status_code=404,detail="Identity client not found")
    version=int(row["secret_version"] or 1)+1;conn.execute("UPDATE identity_clients SET secret_version=? WHERE client_id=?",(version,client_id));security_audit(conn,request.state.identity["principal_id"],"IDENTITY_CLIENT_ROTATED","SUCCESS",client_id,request_ip(request));conn.commit();conn.close();return {"client_id":client_id,"secret_version":version,"client_secret":identity_client_secret(client_id,version)}

@app.get("/api/v1/identity/discovery")
def identity_discovery() -> dict[str,Any]:
    return {"issuer":CONFIG.get("identity_issuer","dpn://identity"),"product":"Unified DPN Identity","version":VERSION,"authentication":["password","totp","recovery_code"],"authorization":["RBAC","clearance","groups","application_scopes"],"token_model":"DPN bearer session (OAuth/OIDC compatibility planned)","endpoints":{"login":"/api/v1/auth/login","me":"/api/v1/auth/me","directory":"/api/v1/identity"}}

@app.get("/api/v1/auth/profile")
def self_profile(request: Request) -> dict[str,Any]:
    identity=request.state.identity; conn=db()
    row=conn.execute("SELECT p.*,c.username,c.mfa_enabled,c.last_login_at,c.password_changed_at FROM principals p LEFT JOIN credentials c ON c.principal_id=p.principal_id WHERE p.principal_id=?",(identity["principal_id"],)).fetchone()
    if not row: conn.close(); raise HTTPException(status_code=404,detail="Identity profile not found")
    out=dict(row); perms,clearance,roles_out=permissions_for_principal(conn,identity["principal_id"]); out["roles"]=roles_out; out["permissions"]=perms; out["clearance"]=clearance; out["session_id"]=identity.get("session_id"); conn.close(); return out

@app.patch("/api/v1/auth/profile")
def update_self_profile(payload: SelfProfileUpdate, request: Request) -> dict[str,Any]:
    identity=request.state.identity; conn=db(); pid=identity["principal_id"]
    if not conn.execute("SELECT 1 FROM principals WHERE principal_id=?",(pid,)).fetchone(): conn.close(); raise HTTPException(status_code=404,detail="Identity profile not found")
    fields=[];params=[]
    for key in ("display_name","email","title","department"):
        value=getattr(payload,key)
        if value is not None: fields.append(f"{key}=?"); params.append(value.strip() if isinstance(value,str) else value)
    if fields:
        fields.append("updated_at=?"); params.append(utcnow()); params.append(pid); conn.execute(f"UPDATE principals SET {', '.join(fields)} WHERE principal_id=?",tuple(params))
    if payload.username is not None:
        username=payload.username.lower().strip()
        try: conn.execute("UPDATE credentials SET username=? WHERE principal_id=?",(username,pid))
        except sqlite3.IntegrityError: conn.rollback(); conn.close(); raise HTTPException(status_code=409,detail="Username already exists")
    security_audit(conn,pid,"SELF_PROFILE_UPDATED","SUCCESS",pid,request_ip(request)); conn.commit()
    row=dict(conn.execute("SELECT p.*,c.username,c.mfa_enabled,c.last_login_at,c.password_changed_at FROM principals p LEFT JOIN credentials c ON c.principal_id=p.principal_id WHERE p.principal_id=?",(pid,)).fetchone()); perms,clearance,roles_out=permissions_for_principal(conn,pid); row["roles"]=roles_out; row["permissions"]=perms; row["clearance"]=clearance; row["session_id"]=identity.get("session_id"); conn.close(); return row

@app.post("/api/v1/auth/change-password")
def change_password(payload: PasswordChangeRequest, request: Request) -> dict[str,str]:
    identity=request.state.identity; conn=db(); cred=conn.execute("SELECT * FROM credentials WHERE principal_id=?",(identity["principal_id"],)).fetchone()
    if not cred or not password_matches(payload.current_password,cred["password_salt"],cred["password_hash"]): conn.close(); raise HTTPException(status_code=401,detail="Current password incorrect")
    salt,digest=password_digest(payload.new_password); conn.execute("UPDATE credentials SET password_salt=?,password_hash=?,password_changed_at=?,failed_attempts=0,locked_until=NULL WHERE principal_id=?",(salt,digest,utcnow(),identity["principal_id"])); conn.execute("UPDATE principals SET must_change_password=0,updated_at=? WHERE principal_id=?",(utcnow(),identity["principal_id"])); conn.execute("UPDATE sessions SET revoked=1 WHERE principal_id=? AND session_id<>?",(identity["principal_id"],identity["session_id"])); security_audit(conn,identity["principal_id"],"PASSWORD_CHANGED","SUCCESS","Password changed; other sessions revoked",request_ip(request)); conn.commit(); conn.close(); return {"status":"changed"}


class SecurityPolicyUpdate(BaseModel):
    value: Any

@app.get("/api/v1/security/posture")
def security_posture() -> dict[str,Any]:
    conn=db(); out=zero_trust_posture(conn); conn.close(); return out

@app.patch("/api/v1/security/policies/{policy_key}")
def update_security_policy(policy_key: str, payload: SecurityPolicyUpdate, request: Request) -> dict[str,Any]:
    allowed={
        "session_hours":("int",1,168),
        "mfa_required_clearance":("int",0,4),
        "trusted_device_days":("int",1,365),
        "legacy_agent_key_enabled":("bool",None,None),
        "privileged_commands_enabled":("bool",None,None),
        "workflow_engine_enabled":("bool",None,None),
    }
    if policy_key not in allowed: raise HTTPException(status_code=400,detail="Unknown or immutable security policy")
    kind,lo,hi=allowed[policy_key]; value=payload.value
    if kind=="bool":
        if isinstance(value, bool):
            value=value
        elif isinstance(value, str) and value.strip().lower() in {"true", "false"}:
            value=value.strip().lower()=="true"
        else:
            raise HTTPException(status_code=400,detail="Policy requires a boolean value")
    else:
        try:value=int(value)
        except Exception:raise HTTPException(status_code=400,detail="Policy requires an integer value")
        if value<lo or value>hi:raise HTTPException(status_code=400,detail=f"Policy value must be between {lo} and {hi}")
    CONFIG[policy_key]=value; save_config(); conn=db(); security_audit(conn,request.state.identity["principal_id"],"ZERO_TRUST_POLICY_CHANGED","SUCCESS",f"{policy_key}={value}",request_ip(request)); conn.commit(); out=zero_trust_posture(conn); conn.close(); return out


class OAuthAuthorizeRequest(BaseModel):
    client_id: str
    redirect_uri: str
    scope: str = "openid profile"
    state: str = ""
    code_challenge: str = ""
    code_challenge_method: str = "S256"
    nonce: str = ""

class OAuthTokenRequest(BaseModel):
    grant_type: str
    client_id: str
    client_secret: str | None = None
    code: str | None = None
    redirect_uri: str | None = None
    code_verifier: str | None = None
    refresh_token: str | None = None

class DeviceCodeRequest(BaseModel):
    client_id: str
    client_secret: str | None = None
    scope: str = "openid profile"

class DeviceApproveRequest(BaseModel):
    user_code: str

class TokenProbeRequest(BaseModel):
    token: str
    client_id: str | None = None
    client_secret: str | None = None

@app.get("/identity/.well-known/openid-configuration")
def oidc_discovery() -> dict[str,Any]:
    issuer=CONFIG.get("identity_issuer","dpn://identity")
    return {"issuer":issuer,"jwks_uri":"/identity/jwks","authorization_endpoint":"/api/v1/oauth/authorize","token_endpoint":"/api/v1/oauth/token","device_authorization_endpoint":"/api/v1/oauth/device/code","introspection_endpoint":"/api/v1/oauth/introspect","revocation_endpoint":"/api/v1/oauth/revoke","response_types_supported":["code"],"grant_types_supported":["authorization_code","refresh_token","client_credentials","urn:ietf:params:oauth:grant-type:device_code"],"subject_types_supported":["public"],"id_token_signing_alg_values_supported":["RS256"],"code_challenge_methods_supported":["S256"],"scopes_supported":["openid","profile","email","groups","clearance","offline_access","operations.read","operations.write","commands.request"]}

@app.get("/identity/jwks")
def oidc_jwks() -> dict[str,Any]: return jwk_document()

@app.post("/api/v1/oauth/authorize")
def oauth_authorize(payload: OAuthAuthorizeRequest, request: Request) -> dict[str,Any]:
    ident=request.state.identity; conn=db(); client=conn.execute("SELECT * FROM identity_clients WHERE client_id=? AND status='ACTIVE'",(payload.client_id,)).fetchone()
    if not client: conn.close(); raise HTTPException(status_code=404,detail="Unknown or inactive DPN Identity client")
    redirects=json.loads(client["redirect_uris_json"] or "[]")
    if payload.redirect_uri not in redirects: conn.close(); raise HTTPException(status_code=400,detail="Redirect URI is not registered")
    try:
        requested=validate_oauth_scopes(client,payload.scope)
    except HTTPException:
        conn.close(); raise
    if payload.code_challenge_method != "S256" or (str(client["client_type"]).upper()=="PUBLIC" and not payload.code_challenge):
        conn.close(); raise HTTPException(status_code=400,detail="S256 PKCE challenge required for public applications")
    if payload.code_challenge and (len(payload.code_challenge)!=43 or any(c not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" for c in payload.code_challenge)):
        conn.close(); raise HTTPException(status_code=400,detail="Invalid S256 PKCE challenge")
    raw=secrets.token_urlsafe(40); now=datetime.now(timezone.utc); exp=now+timedelta(minutes=5)
    conn.execute("INSERT INTO oauth_authorization_codes(code_hash,principal_id,client_id,redirect_uri,scopes_json,code_challenge,code_challenge_method,nonce,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?,?,?)",(oauth_secret_hash(raw),ident["principal_id"],payload.client_id,payload.redirect_uri,json.dumps(requested),payload.code_challenge,payload.code_challenge_method,payload.nonce,now.isoformat(),exp.isoformat()))
    security_audit(conn,ident["principal_id"],"OIDC_AUTHORIZATION_CODE_ISSUED","SUCCESS",payload.client_id,request_ip(request)); conn.commit(); conn.close()
    return {"code":raw,"state":payload.state,"redirect_uri":payload.redirect_uri,"expires_in":300}

def _client_auth(conn, client_id: str, client_secret: str | None) -> sqlite3.Row:
    client=conn.execute("SELECT * FROM identity_clients WHERE client_id=? AND status='ACTIVE'",(client_id,)).fetchone()
    if not client: raise HTTPException(status_code=401,detail="Invalid client")
    if str(client["client_type"]).upper()!="PUBLIC":
        expected=identity_client_secret(client_id,int(client["secret_version"] or 1))
        if not client_secret or not secrets.compare_digest(expected,client_secret): raise HTTPException(status_code=401,detail="Invalid client credentials")
    return client

def _token_response(conn, principal_id: str, client_id: str, scopes: list[str], include_refresh: bool=True, nonce: str="") -> dict[str,Any]:
    p=conn.execute("SELECT * FROM principals WHERE principal_id=? AND status='ACTIVE'",(principal_id,)).fetchone()
    if not p: raise HTTPException(status_code=401,detail="Identity is inactive")
    perms,clearance,role_ids=permissions_for_principal(conn,principal_id); groups=[r["group_id"] for r in rows(conn,"SELECT group_id FROM identity_group_members WHERE principal_id=?",(principal_id,))]
    claims={}
    if "profile" in scopes: claims["name"]=p["display_name"]
    if "groups" in scopes: claims.update({"roles":role_ids,"groups":groups})
    if "clearance" in scopes: claims["clearance"]=clearance
    if any(scope.startswith("operations.") or scope=="commands.request" for scope in scopes): claims["permissions"]=perms
    if nonce: claims["nonce"]=nonce
    claims["token_use"] = "access"
    access,jti=issue_identity_jwt(principal_id,client_id,scopes,claims)
    result={"access_token":access,"token_type":"Bearer","expires_in":int(CONFIG.get("oidc_access_token_minutes",15))*60,"scope":" ".join(scopes)}
    if "openid" in scopes:
        id_claims={}
        if "profile" in scopes: id_claims["name"]=p["display_name"]
        if "email" in scopes: id_claims["email"]=p["email"]
        if "groups" in scopes: id_claims.update({"roles":role_ids,"groups":groups})
        if "clearance" in scopes: id_claims["clearance"]=clearance
        if nonce: id_claims["nonce"]=nonce
        id_claims["token_use"] = "id"
        idt,_=issue_identity_jwt(principal_id,client_id,scopes,id_claims)
        result["id_token"]=idt
    if include_refresh and "offline_access" in scopes:
        raw=secrets.token_urlsafe(48); exp=datetime.now(timezone.utc)+timedelta(days=int(CONFIG.get("oidc_refresh_token_days",30)))
        conn.execute("INSERT INTO oauth_refresh_tokens(token_hash,principal_id,client_id,scopes_json,created_at,expires_at) VALUES(?,?,?,?,?,?)",(oauth_secret_hash(raw),principal_id,client_id,json.dumps(scopes),utcnow(),exp.isoformat())); result["refresh_token"]=raw
    return result

@app.post("/api/v1/oauth/token")
def oauth_token(payload: OAuthTokenRequest) -> dict[str,Any]:
    conn=db(); client=_client_auth(conn,payload.client_id,payload.client_secret); grant=payload.grant_type
    if grant=="authorization_code":
        if not payload.code: conn.close(); raise HTTPException(status_code=400,detail="Authorization code required")
        row=conn.execute("SELECT * FROM oauth_authorization_codes WHERE code_hash=?",(oauth_secret_hash(payload.code),)).fetchone()
        if not row or row["used_at"]: conn.close(); raise HTTPException(status_code=400,detail="Invalid or used authorization code")
        if row["client_id"]!=payload.client_id or row["redirect_uri"]!=(payload.redirect_uri or ""): conn.close(); raise HTTPException(status_code=400,detail="Authorization code binding mismatch")
        if datetime.fromisoformat(row["expires_at"])<datetime.now(timezone.utc): conn.close(); raise HTTPException(status_code=400,detail="Authorization code expired")
        if row["code_challenge"] and not verify_pkce(payload.code_verifier or "",row["code_challenge"],row["code_challenge_method"]): conn.close(); raise HTTPException(status_code=400,detail="PKCE verification failed")
        scopes=json.loads(row["scopes_json"])
        try: validate_oauth_scopes(client," ".join(scopes))
        except HTTPException: conn.close(); raise
        conn.execute("UPDATE oauth_authorization_codes SET used_at=? WHERE code_hash=?",(utcnow(),oauth_secret_hash(payload.code))); result=_token_response(conn,row["principal_id"],payload.client_id,scopes,True,row["nonce"] or ""); conn.commit(); conn.close(); return result
    if grant=="refresh_token":
        if not payload.refresh_token: conn.close(); raise HTTPException(status_code=400,detail="Refresh token required")
        row=conn.execute("SELECT * FROM oauth_refresh_tokens WHERE token_hash=? AND revoked_at IS NULL",(oauth_secret_hash(payload.refresh_token),)).fetchone()
        if not row or row["client_id"]!=payload.client_id: conn.close(); raise HTTPException(status_code=400,detail="Invalid refresh token")
        if datetime.fromisoformat(row["expires_at"])<datetime.now(timezone.utc): conn.close(); raise HTTPException(status_code=400,detail="Refresh token expired")
        scopes=json.loads(row["scopes_json"])
        try: validate_oauth_scopes(client," ".join(scopes))
        except HTTPException: conn.close(); raise
        updated=conn.execute("UPDATE oauth_refresh_tokens SET revoked_at=? WHERE token_hash=? AND revoked_at IS NULL",(utcnow(),oauth_secret_hash(payload.refresh_token)))
        if not updated.rowcount: conn.rollback(); conn.close(); raise HTTPException(status_code=400,detail="Invalid refresh token")
        result=_token_response(conn,row["principal_id"],payload.client_id,scopes,True); conn.commit(); conn.close(); return result
    if grant=="client_credentials":
        if str(client["client_type"]).upper()=="PUBLIC": conn.close(); raise HTTPException(status_code=401,detail="Public clients cannot use client_credentials")
        scopes=[s for s in (json.loads(client["scopes_json"] or "[]")) if s!="openid"]
        token,_=issue_identity_jwt(payload.client_id,payload.client_id,scopes,{"client":True,"project_id":client["project_id"],"token_use":"access"}); conn.close(); return {"access_token":token,"token_type":"Bearer","expires_in":int(CONFIG.get("oidc_access_token_minutes",15))*60,"scope":" ".join(scopes)}
    if grant=="urn:ietf:params:oauth:grant-type:device_code": conn.close(); raise HTTPException(status_code=400,detail="Use /api/v1/oauth/device/token for device-code polling")
    conn.close(); raise HTTPException(status_code=400,detail="Unsupported grant type")

@app.post("/api/v1/oauth/device/code")
def oauth_device_code(payload: DeviceCodeRequest) -> dict[str,Any]:
    conn=db(); client=_client_auth(conn,payload.client_id,payload.client_secret)
    try: scopes=validate_oauth_scopes(client,payload.scope)
    except HTTPException: conn.close(); raise
    raw=secrets.token_urlsafe(40); user='-'.join([secrets.token_hex(2).upper(),secrets.token_hex(2).upper()]); exp=datetime.now(timezone.utc)+timedelta(minutes=int(CONFIG.get("device_code_minutes",10)))
    conn.execute("INSERT INTO oauth_device_codes(device_code_hash,user_code,client_id,scopes_json,created_at,expires_at) VALUES(?,?,?,?,?,?)",(oauth_secret_hash(raw),user,payload.client_id,json.dumps(scopes),utcnow(),exp.isoformat()));conn.commit();conn.close();return {"device_code":raw,"user_code":user,"verification_uri":"/identity/device","expires_in":int(CONFIG.get("device_code_minutes",10))*60,"interval":5}

@app.post("/api/v1/oauth/device/approve")
def oauth_device_approve(payload: DeviceApproveRequest, request: Request) -> dict[str,str]:
    conn=db(); row=conn.execute("SELECT * FROM oauth_device_codes WHERE user_code=?",(payload.user_code.upper(),)).fetchone()
    if not row: conn.close(); raise HTTPException(status_code=404,detail="Device code not found")
    if row["status"]!="PENDING" or datetime.fromisoformat(row["expires_at"])<=datetime.now(timezone.utc): conn.close(); raise HTTPException(status_code=409,detail="Device code is no longer pending")
    client=conn.execute("SELECT * FROM identity_clients WHERE client_id=? AND status='ACTIVE'",(row["client_id"],)).fetchone()
    if not client: conn.close(); raise HTTPException(status_code=409,detail="Application is inactive")
    try: validate_oauth_scopes(client," ".join(json.loads(row["scopes_json"])))
    except HTTPException: conn.close(); raise
    conn.execute("UPDATE oauth_device_codes SET principal_id=?,status='APPROVED',approved_at=? WHERE user_code=?",(request.state.identity["principal_id"],utcnow(),payload.user_code.upper()));security_audit(conn,request.state.identity["principal_id"],"DEVICE_AUTH_APPROVED","SUCCESS",row["client_id"],request_ip(request));conn.commit();conn.close();return {"status":"approved"}

@app.post("/api/v1/oauth/device/token")
def oauth_device_token(payload: TokenProbeRequest) -> dict[str,Any]:
    conn=db(); client=_client_auth(conn,payload.client_id or "",payload.client_secret); row=conn.execute("SELECT * FROM oauth_device_codes WHERE device_code_hash=?",(oauth_secret_hash(payload.token),)).fetchone()
    if not row or row["client_id"]!=payload.client_id: conn.close(); raise HTTPException(status_code=400,detail="invalid_grant")
    if datetime.fromisoformat(row["expires_at"])<datetime.now(timezone.utc): conn.close(); raise HTTPException(status_code=400,detail="expired_token")
    if row["status"]!="APPROVED": conn.close(); raise HTTPException(status_code=428,detail="authorization_pending")
    try: scopes=validate_oauth_scopes(client," ".join(json.loads(row["scopes_json"])))
    except HTTPException: conn.close(); raise
    result=_token_response(conn,row["principal_id"],row["client_id"],scopes,True);conn.execute("UPDATE oauth_device_codes SET status='USED' WHERE device_code_hash=? AND status='APPROVED'",(oauth_secret_hash(payload.token),));conn.commit();conn.close();return result

@app.post("/api/v1/oauth/introspect")
def oauth_introspect(payload: TokenProbeRequest) -> dict[str,Any]:
    conn=db(); client=_client_auth(conn,payload.client_id or "",payload.client_secret);
    if str(client["client_type"]).upper()=="PUBLIC": conn.close(); raise HTTPException(status_code=401,detail="Token introspection requires a confidential client")
    try:
        data=jwt.decode(payload.token,identity_public_key(),algorithms=["RS256"],audience=client["client_id"],issuer=CONFIG["identity_issuer"])
        if data.get("token_use") != "access": return {"active":False}
        if conn.execute("SELECT 1 FROM oauth_revoked_access_tokens WHERE jti=?",(data.get("jti"),)).fetchone(): return {"active":False}
        if data.get("client"):
            if data.get("sub")!=client["client_id"]: return {"active":False}
        elif not conn.execute("SELECT 1 FROM principals WHERE principal_id=? AND status='ACTIVE'",(data.get("sub"),)).fetchone():
            return {"active":False}
        return {"active":True,**data}
    except Exception: return {"active":False}
    finally: conn.close()

@app.post("/api/v1/oauth/revoke")
def oauth_revoke(payload: TokenProbeRequest) -> dict[str,bool]:
    conn=db(); client=_client_auth(conn,payload.client_id or "",payload.client_secret)
    conn.execute("UPDATE oauth_refresh_tokens SET revoked_at=? WHERE token_hash=? AND client_id=?",(utcnow(),oauth_secret_hash(payload.token),client["client_id"]))
    try:
        data=jwt.decode(payload.token,identity_public_key(),algorithms=["RS256"],audience=client["client_id"],issuer=CONFIG["identity_issuer"])
        conn.execute("INSERT OR IGNORE INTO oauth_revoked_access_tokens(jti,client_id,revoked_at) VALUES(?,?,?)",(data["jti"],client["client_id"],utcnow()))
    except (jwt.PyJWTError,KeyError): pass
    conn.commit();conn.close();return {"revoked":True}

@app.get("/api/v1/identity/authority")
def identity_authority(request: Request) -> dict[str,Any]:
    conn=db(); scopes=rows(conn,"SELECT * FROM identity_scopes ORDER BY scope"); clients=rows(conn,"SELECT * FROM identity_clients ORDER BY name"); devices=rows(conn,"SELECT * FROM trusted_devices ORDER BY id DESC LIMIT 100"); passkeys=rows(conn,"SELECT credential_id,principal_id,display_name,status,created_at,last_used FROM webauthn_credentials ORDER BY created_at DESC LIMIT 100"); active_refresh=conn.execute("SELECT COUNT(*) FROM oauth_refresh_tokens WHERE revoked_at IS NULL AND expires_at>?",(utcnow(),)).fetchone()[0]; pending_devices=conn.execute("SELECT COUNT(*) FROM oauth_device_codes WHERE status='PENDING' AND expires_at>?",(utcnow(),)).fetchone()[0]; conn.close(); return {"issuer":CONFIG.get("identity_issuer"),"signing_algorithm":"RS256","signing_kid":identity_kid(),"scopes":scopes,"clients":clients,"trusted_devices":devices,"passkeys":passkeys,"active_refresh_tokens":active_refresh,"pending_device_authorizations":pending_devices,"features":{"authorization_code_pkce":True,"client_credentials":True,"refresh_tokens":True,"device_authorization":True,"jwks":True,"webauthn":"GROUNDWORK"}}

@app.get("/api/v1/topology")
def topology() -> dict[str, Any]:
    conn = db()
    ps = rows(conn, "SELECT * FROM projects ORDER BY id")
    svcs = rows(conn, "SELECT * FROM services ORDER BY id")
    ast = rows(conn, "SELECT * FROM assets ORDER BY id")
    deps = rows(conn, "SELECT * FROM service_dependencies ORDER BY id")
    ints = rows(conn, "SELECT * FROM integrations ORDER BY id")
    iroutes = rows(conn, "SELECT * FROM integration_routes ORDER BY id")
    program_health, program_summary = integration_health_snapshot(conn)
    conn.close()
    edges = [{"from": s["project_id"], "to": s["service_id"], "type": "contains"} for s in svcs] + [{"from": s["service_id"], "to": s["host"], "type": "runs_on"} for s in svcs] + [{"from": d["service_id"], "to": d["depends_on_service_id"], "type": "depends_on", "dependency_type": d["dependency_type"]} for d in deps]
    edges += [{"from": r["from_integration"], "to": r["to_integration"], "type": "integration_bus", "topic": r["topic"], "status": r["status"]} for r in iroutes]
    return {"projects": ps, "services": svcs, "assets": ast, "dependencies": deps, "integrations": ints, "integration_routes": iroutes, "program_health": program_health, "program_health_summary": program_summary, "edges": edges}



@app.get("/api/v1/topology/projects/{project_id}")
def topology_project_detail(project_id: str) -> dict[str, Any]:
    conn = db()
    prow = conn.execute("SELECT * FROM projects WHERE project_id=?", (project_id,)).fetchone()
    if not prow:
        conn.close(); raise HTTPException(status_code=404, detail="Project not found")
    project = dict(prow)
    services = rows(conn, "SELECT * FROM services WHERE project_id=? ORDER BY name", (project_id,))
    service_ids = [s["service_id"] for s in services]
    host_names = sorted({s["host"] for s in services if s.get("host")})
    assets: list[dict[str, Any]] = []
    for host in host_names:
        a = conn.execute("SELECT * FROM assets WHERE hostname=? OR asset_id=? ORDER BY id LIMIT 1", (host, host)).fetchone()
        if a:
            assets.append(dict(a))
        else:
            assets.append({"asset_id": host, "hostname": host, "asset_type": "UNENROLLED_HOST", "status": "UNENROLLED", "health": 0, "cpu": 0, "memory": 0, "disk": 0, "ip_address": "", "agent_version": "", "last_seen": None})
    asset_ids = [a["asset_id"] for a in assets if a.get("asset_type") != "UNENROLLED_HOST"]
    dependencies: list[dict[str, Any]] = []
    if service_ids:
        placeholders = ",".join("?" for _ in service_ids)
        dep_rows = rows(conn, f"SELECT * FROM service_dependencies WHERE service_id IN ({placeholders}) OR depends_on_service_id IN ({placeholders}) ORDER BY id", tuple(service_ids + service_ids))
        svc_lookup = {r["service_id"]: r for r in rows(conn, "SELECT * FROM services ORDER BY id")}
        for d in dep_rows:
            item = dict(d)
            item["service"] = svc_lookup.get(d["service_id"])
            item["depends_on"] = svc_lookup.get(d["depends_on_service_id"])
            dependencies.append(item)
    integration = conn.execute("SELECT * FROM integrations WHERE project_id=?", (project_id,)).fetchone()
    integration_obj = dict(integration) if integration else None
    integration_routes: list[dict[str, Any]] = []
    integration_events: list[dict[str, Any]] = []
    if integration_obj:
        iid = integration_obj["integration_id"]
        integration_routes = rows(conn, "SELECT * FROM integration_routes WHERE from_integration=? OR to_integration=? ORDER BY id", (iid, iid))
        integration_events = rows(conn, "SELECT * FROM integration_events WHERE integration_id=? ORDER BY id DESC LIMIT 30", (iid,))
    source_terms = [project["name"], project_id] + service_ids + host_names
    alert_rows = rows(conn, "SELECT * FROM alerts WHERE status='OPEN' ORDER BY id DESC")
    alerts_out = []
    for a in alert_rows:
        blob = " ".join(str(a.get(k) or "") for k in ("source","title","detail","asset_id"))
        if any(term and term.lower() in blob.lower() for term in source_terms): alerts_out.append(a)
    alert_ids = [a["alert_id"] for a in alerts_out]
    incidents_out: list[dict[str, Any]] = []
    if alert_ids:
        ph = ",".join("?" for _ in alert_ids)
        incidents_out = rows(conn, f"SELECT DISTINCT i.* FROM incidents i JOIN incident_alerts ia ON ia.incident_id=i.incident_id WHERE ia.alert_id IN ({ph}) ORDER BY i.id DESC", tuple(alert_ids))
    # Include incidents whose affected text directly names this project or one of its hosts.
    for inc in rows(conn, "SELECT * FROM incidents ORDER BY id DESC"):
        if any(term and term.lower() in str(inc.get("affected") or "").lower() for term in [project["name"], *host_names]):
            if not any(x["incident_id"] == inc["incident_id"] for x in incidents_out): incidents_out.append(inc)
    event_rows = rows(conn, "SELECT * FROM events ORDER BY id DESC LIMIT 250")
    events_out=[]
    for e in event_rows:
        blob=f"{e.get('source','')} {e.get('message','')}"
        if any(term and term.lower() in blob.lower() for term in source_terms): events_out.append(e)
        if len(events_out)>=40: break
    maintenance=[]; commands=[]; host_radii=[]
    for aid in asset_ids:
        maintenance.extend(rows(conn, "SELECT * FROM maintenance_windows WHERE target_id=? ORDER BY starts_at DESC LIMIT 10", (aid,)))
        commands.extend(rows(conn, "SELECT * FROM commands WHERE asset_id=? ORDER BY id DESC LIMIT 15", (aid,)))
        host_radii.append({"asset_id": aid, **blast_radius(conn, aid)})
    workflows = rows(conn, "SELECT w.*, (SELECT COUNT(*) FROM workflow_steps s WHERE s.workflow_id=w.workflow_id) step_count FROM workflow_definitions w WHERE enabled=1 ORDER BY id")
    recent_runs = rows(conn, "SELECT r.*,w.name workflow_name,w.risk workflow_risk FROM workflow_runs r JOIN workflow_definitions w ON w.workflow_id=r.workflow_id ORDER BY r.id DESC LIMIT 60")
    filtered_runs=[]
    for r in recent_runs:
        context=str(r.get("context_json") or "")
        if any(term and term.lower() in context.lower() for term in [project_id,*host_names,*service_ids]): filtered_runs.append(r)
    max_impact=max([int(x.get("impact_score") or 0) for x in host_radii], default=0)
    stats={
        "service_count": len(services), "host_count": len(host_names), "enrolled_host_count": len(asset_ids),
        "open_alert_count": len(alerts_out), "active_incident_count": sum(1 for i in incidents_out if str(i.get("status")).upper() not in {"RESOLVED","CLOSED"}),
        "dependency_count": len(dependencies), "integration_route_count": len(integration_routes), "max_blast_radius": max_impact,
        "avg_service_health": round(sum(float(s.get("health") or 0) for s in services)/len(services),1) if services else float(project.get("health") or 0),
        "avg_latency_ms": round(sum(float(s.get("latency") or 0) for s in services)/len(services),1) if services else 0,
    }
    conn.close()
    return {"project":project,"services":services,"hosts":assets,"dependencies":dependencies,"alerts":alerts_out,"incidents":incidents_out,"integration":integration_obj,"integration_routes":integration_routes,"integration_events":integration_events,"events":events_out,"maintenance":maintenance,"commands":commands,"workflows":workflows,"workflow_runs":filtered_runs,"blast_radius":host_radii,"stats":stats}


PROGRAM_NODE_LABELS = {
    "DPN ECS": "ECS",
    "DPN WatchTower": "WATCHTOWER",
    "Death the Developer": "DTD",
    "DPN Aqua Labs": "AQUA",
    "DPN Workforce": "WORKFORCE",
    "DPN AI": "AI",
}


def _json_object(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return dict(raw)
    try:
        value = json.loads(raw or "{}")
        return dict(value) if isinstance(value, dict) else {}
    except (TypeError, ValueError, json.JSONDecodeError):
        return {}


def _timestamp_age_seconds(value: Any, now: datetime | None = None) -> float | None:
    if not value:
        return None
    try:
        seen = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if seen.tzinfo is None:
            seen = seen.replace(tzinfo=timezone.utc)
        return max(0.0, ((now or datetime.now(timezone.utc)) - seen).total_seconds())
    except (TypeError, ValueError, OverflowError):
        return None


def integration_health_snapshot(conn: sqlite3.Connection) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Return one stable, UI-friendly health contract for every linked program.

    The database keeps the raw signed event and telemetry payloads.  This
    projection applies the same 30/90 second freshness rules used by the
    operational sweep, so a read is truthful even between sweep ticks.
    """
    now = datetime.now(timezone.utc)
    integrations = rows(conn, "SELECT i.*, p.name project_name FROM integrations i LEFT JOIN projects p ON p.project_id=i.project_id ORDER BY i.id")
    latest_events = rows(conn, """SELECT e.* FROM integration_events e
        JOIN (SELECT integration_id, MAX(id) AS max_id FROM integration_events GROUP BY integration_id) x
          ON x.integration_id=e.integration_id AND x.max_id=e.id""")
    latest_by_integration = {e["integration_id"]: e for e in latest_events}
    route_counts: dict[str, int] = {}
    for route in rows(conn, "SELECT from_integration,to_integration FROM integration_routes"):
        for endpoint in (route["from_integration"], route["to_integration"]):
            if endpoint != "DPN-OC":
                route_counts[endpoint] = route_counts.get(endpoint, 0) + 1
    event_counts = {r["integration_id"]: int(r["count"] or 0) for r in rows(conn, "SELECT integration_id,COUNT(*) count FROM integration_events GROUP BY integration_id")}
    programs: list[dict[str, Any]] = []
    for item in integrations:
        iid = str(item["integration_id"])
        latest = latest_by_integration.get(iid)
        telemetry = _json_object(item.get("telemetry_json"))
        latest_payload = _json_object(latest.get("payload_json")) if latest else {}
        nested = latest_payload.get("telemetry") or latest_payload.get("health_data")
        if isinstance(nested, dict):
            telemetry = {**telemetry, **nested}
        age = _timestamp_age_seconds(item.get("last_seen"), now)
        raw_status = str(item.get("status") or "AWAITING_LINK").upper()
        status = raw_status
        health = max(0, min(100, int(item.get("health") or 0)))
        if age is not None:
            if age > 90:
                status, health = "OFFLINE", 0
            elif age > 30 and status not in {"OFFLINE", "AWAITING_LINK"}:
                status, health = "DEGRADED", min(health, 60)
        elif raw_status == "ONLINE":
            status, health = "AWAITING_LINK", 0
        telemetry.setdefault("latency_ms", item.get("latency_ms") or (latest.get("latency_ms") if latest else 0))
        program = {
            "integration_id": iid,
            "project_id": item.get("project_id") or "",
            "project_name": item.get("project_name") or "",
            "name": item.get("name") or iid,
            "topology_label": PROGRAM_NODE_LABELS.get(item.get("name"), str(item.get("name") or iid).upper()),
            "kind": item.get("kind") or "APPLICATION",
            "status": status,
            "online": status == "ONLINE" and age is not None and age <= 30,
            "link_state": "LINKED" if age is not None else "AWAITING_LINK",
            "health": health,
            "version": item.get("version") or "",
            "endpoint": item.get("endpoint") or "",
            "capabilities": [],
            "last_seen": item.get("last_seen"),
            "heartbeat_age_seconds": round(age, 1) if age is not None else None,
            "health_source": "SIGNED_HEARTBEAT" if age is not None else "AWAITING_LINK",
            "telemetry": telemetry,
            "event_count": event_counts.get(iid, 0),
            "route_count": route_counts.get(iid, 0),
            "last_event": {
                "event_id": latest.get("event_id"),
                "event_type": latest.get("event_type"),
                "topic": latest.get("topic"),
                "severity": latest.get("severity"),
                "latency_ms": latest.get("latency_ms"),
                "created_at": latest.get("created_at"),
            } if latest else None,
        }
        try:
            program["capabilities"] = json.loads(item.get("capabilities_json") or "[]")
            if not isinstance(program["capabilities"], list):
                program["capabilities"] = []
        except (TypeError, ValueError, json.JSONDecodeError):
            program["capabilities"] = []
        programs.append(program)
    counts = {key: sum(1 for p in programs if p["status"] == key) for key in ("ONLINE", "DEGRADED", "OFFLINE", "AWAITING_LINK", "CRITICAL")}
    linked = sum(1 for p in programs if p["link_state"] == "LINKED")
    summary = {
        "total": len(programs),
        "linked": linked,
        "online": counts["ONLINE"],
        "degraded": counts["DEGRADED"],
        "offline": counts["OFFLINE"],
        "awaiting_link": counts["AWAITING_LINK"],
        "critical": counts["CRITICAL"],
        "fabric_health": round(sum(int(p["health"]) for p in programs) / (len(programs) or 1)),
        "generated_at": utcnow(),
    }
    return programs, summary


@app.get("/api/v1/programs")
def programs_list() -> dict[str, Any]:
    conn = db()
    programs, summary = integration_health_snapshot(conn)
    conn.close()
    return {"programs": programs, "summary": summary}


@app.get("/api/v1/programs/health")
def programs_health() -> dict[str, Any]:
    conn = db()
    programs, summary = integration_health_snapshot(conn)
    conn.close()
    return {"programs": programs, "summary": summary}


@app.get("/api/v1/program-health")
def program_health_alias() -> dict[str, Any]:
    return programs_health()


def integration_secret(integration_id: str, version: int) -> str:
    material = f"{integration_id}:{version}".encode("utf-8")
    key = str(CONFIG["integration_master_key"]).encode("utf-8")
    return _b64e(hmac.new(key, material, hashlib.sha256).digest())


def ensure_delivery_schema(conn: sqlite3.Connection) -> None:
    conn.execute("""CREATE TABLE IF NOT EXISTS integration_deliveries (
        delivery_id TEXT PRIMARY KEY, route_id TEXT NOT NULL, event_id TEXT NOT NULL,
        from_integration TEXT NOT NULL, to_integration TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'PENDING', created_at TEXT NOT NULL, acknowledged_at TEXT,
        UNIQUE(route_id,event_id))""")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_integration_deliveries_inbox ON integration_deliveries(to_integration,status,created_at)")


def integration_signature(secret: str, integration_id: str, timestamp: str, nonce: str, body: bytes, operation: str="events") -> str:
    body_hash = hashlib.sha256(body).hexdigest()
    # Preserve v0.12 event senders; the new operations are explicitly domain-separated.
    canonical = (f"{integration_id}|{timestamp}|{nonce}|{body_hash}" if operation=="events" else f"{integration_id}|{timestamp}|{nonce}|{operation}|{body_hash}").encode("utf-8")
    return hmac.new(secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()


def verify_integration_request(conn: sqlite3.Connection, integration_id: str, timestamp: str, nonce: str, signature: str, body: bytes, operation: str="events") -> dict[str, Any]:
    row = conn.execute("SELECT * FROM integrations WHERE integration_id=?", (integration_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=401, detail="Unknown integration identity")
    try:
        ts = datetime.fromtimestamp(float(timestamp), timezone.utc)
    except Exception:
        raise HTTPException(status_code=401, detail="Invalid integration timestamp")
    if abs((datetime.now(timezone.utc)-ts).total_seconds()) > 120:
        raise HTTPException(status_code=401, detail="Integration request outside replay window")
    if conn.execute("SELECT 1 FROM integration_nonces WHERE integration_id=? AND nonce=?", (integration_id,nonce)).fetchone():
        raise HTTPException(status_code=409, detail="Integration nonce replay rejected")
    secret = integration_secret(integration_id, int(row["secret_version"]))
    expected = integration_signature(secret, integration_id, timestamp, nonce, body, operation)
    if not secrets.compare_digest(expected, signature):
        raise HTTPException(status_code=401, detail="Invalid integration signature")
    conn.execute("INSERT INTO integration_nonces(integration_id,nonce,seen_at) VALUES(?,?,?)", (integration_id,nonce,utcnow()))
    conn.execute("DELETE FROM integration_nonces WHERE seen_at < ?", ((datetime.now(timezone.utc)-timedelta(minutes=10)).isoformat(),))
    return dict(row)



class WorkflowRunRequest(BaseModel):
    context: dict[str, Any] = Field(default_factory=dict)
    trigger_ref: str = ""

class WorkflowToggleRequest(BaseModel):
    enabled: bool

@app.get("/api/v1/workflows")
def workflows_list() -> list[dict[str, Any]]:
    conn=db(); defs=rows(conn,"SELECT * FROM workflow_definitions ORDER BY id")
    for item in defs: item["steps"]=rows(conn,"SELECT * FROM workflow_steps WHERE workflow_id=? ORDER BY step_order",(item["workflow_id"],))
    conn.close(); return defs

@app.patch("/api/v1/workflows/{workflow_id}")
def workflow_toggle(workflow_id: str, payload: WorkflowToggleRequest, request: Request) -> dict[str, Any]:
    if not has_permission(request.state.identity,"automation.manage",3): raise HTTPException(status_code=403,detail="Automation management clearance required")
    conn=db(); cur=conn.execute("UPDATE workflow_definitions SET enabled=? WHERE workflow_id=?",(1 if payload.enabled else 0,workflow_id))
    if not cur.rowcount: conn.close(); raise HTTPException(status_code=404,detail="Workflow not found")
    security_audit(conn,request.state.identity["principal_id"],"WORKFLOW_POLICY_CHANGED","SUCCESS",f"{workflow_id} enabled={payload.enabled}",request_ip(request)); conn.commit(); out=dict(conn.execute("SELECT * FROM workflow_definitions WHERE workflow_id=?",(workflow_id,)).fetchone()); conn.close(); return out

@app.post("/api/v1/workflows/{workflow_id}/run")
def workflow_run(workflow_id: str, payload: WorkflowRunRequest, request: Request) -> dict[str, Any]:
    identity=request.state.identity; conn=db(); definition=conn.execute("SELECT * FROM workflow_definitions WHERE workflow_id=? AND enabled=1",(workflow_id,)).fetchone()
    if not definition: conn.close(); raise HTTPException(status_code=404,detail="Workflow not found or disabled")
    if not has_permission(identity,"automation.run",int(definition["required_clearance"] or 2)): conn.close(); raise HTTPException(status_code=403,detail=f"Workflow requires Level {definition['required_clearance']} automation clearance")
    try: rid=start_workflow(conn,workflow_id,"MANUAL",payload.trigger_ref,payload.context,identity["principal_id"])
    except ValueError as exc: conn.close(); raise HTTPException(status_code=409,detail=str(exc))
    security_audit(conn,identity["principal_id"],"WORKFLOW_STARTED","SUCCESS",rid,request_ip(request)); process_workflow_runs(conn); conn.commit(); out=dict(conn.execute("SELECT * FROM workflow_runs WHERE run_id=?",(rid,)).fetchone()); conn.close(); return out

@app.get("/api/v1/workflow-runs")
def workflow_runs(status: str | None=None, limit: int=Query(default=100,ge=1,le=500)) -> list[dict[str, Any]]:
    conn=db(); sql="SELECT r.*,w.name workflow_name,w.risk workflow_risk FROM workflow_runs r JOIN workflow_definitions w ON w.workflow_id=r.workflow_id"; params=[]
    if status: sql+=" WHERE r.status=?"; params.append(status.upper())
    sql+=" ORDER BY r.id DESC LIMIT ?"; params.append(limit); out=rows(conn,sql,tuple(params)); conn.close(); return out

@app.get("/api/v1/workflow-runs/{run_id}")
def workflow_run_detail(run_id: str) -> dict[str, Any]:
    conn=db(); row=conn.execute("SELECT r.*,w.name workflow_name,w.description workflow_description,w.risk workflow_risk FROM workflow_runs r JOIN workflow_definitions w ON w.workflow_id=r.workflow_id WHERE r.run_id=?",(run_id,)).fetchone()
    if not row: conn.close(); raise HTTPException(status_code=404,detail="Workflow run not found")
    out=dict(row); out["steps"]=rows(conn,"SELECT s.*,sr.status run_status,sr.output_json,sr.error_text,sr.started_at,sr.completed_at FROM workflow_steps s LEFT JOIN workflow_step_runs sr ON sr.step_id=s.step_id AND sr.run_id=? WHERE s.workflow_id=? ORDER BY s.step_order",(run_id,out["workflow_id"])); out["events"]=rows(conn,"SELECT * FROM workflow_events WHERE run_id=? ORDER BY id",(run_id,)); out["approvals"]=rows(conn,"SELECT * FROM workflow_approvals WHERE run_id=? ORDER BY created_at",(run_id,)); conn.close(); return out

@app.post("/api/v1/workflow-runs/{run_id}/approve")
def workflow_approve(run_id: str, request: Request) -> dict[str, Any]:
    identity=request.state.identity; conn=db(); run=conn.execute("SELECT * FROM workflow_runs WHERE run_id=?",(run_id,)).fetchone()
    if not run: conn.close(); raise HTTPException(status_code=404,detail="Workflow run not found")
    if run["status"] != "WAITING_APPROVAL": conn.close(); raise HTTPException(status_code=409,detail="Workflow is not waiting for approval")
    step=conn.execute("SELECT * FROM workflow_steps WHERE workflow_id=? AND step_order=?",(run["workflow_id"],run["current_step"])).fetchone()
    if not step or step["action_type"]!="WAIT_APPROVAL": conn.close(); raise HTTPException(status_code=409,detail="Workflow is not at an approval gate")
    if identity["principal_id"]==run["started_by"]: conn.close(); raise HTTPException(status_code=409,detail="Workflow starter cannot approve their own gated workflow")
    if not has_permission(identity,"automation.approve",int(step["required_clearance"] or 2)): conn.close(); raise HTTPException(status_code=403,detail="Insufficient workflow approval clearance")
    try: conn.execute("INSERT INTO workflow_approvals(run_id,step_id,principal_id,decision,created_at) VALUES(?,?,?,?,?)",(run_id,step["step_id"],identity["principal_id"],"APPROVED",utcnow()))
    except sqlite3.IntegrityError: conn.close(); raise HTTPException(status_code=409,detail="You already approved this workflow step")
    workflow_event(conn,run_id,"APPROVAL",f"{identity['display_name']} approved {step['name']}"); conn.execute("UPDATE workflow_runs SET status='RUNNING',updated_at=? WHERE run_id=? AND status='WAITING_APPROVAL'",(utcnow(),run_id)); process_workflow_runs(conn); security_audit(conn,identity["principal_id"],"WORKFLOW_APPROVAL","SUCCESS",run_id,request_ip(request)); conn.commit(); out=dict(conn.execute("SELECT * FROM workflow_runs WHERE run_id=?",(run_id,)).fetchone()); conn.close(); return out

@app.post("/api/v1/workflow-runs/{run_id}/cancel")
def workflow_cancel(run_id: str, request: Request) -> dict[str, Any]:
    identity=request.state.identity
    if not has_permission(identity,"automation.manage",3): raise HTTPException(status_code=403,detail="Automation management clearance required")
    conn=db(); cur=conn.execute("UPDATE workflow_runs SET status='CANCELLED',updated_at=?,completed_at=? WHERE run_id=? AND status NOT IN ('COMPLETED','FAILED','CANCELLED','REJECTED')",(utcnow(),utcnow(),run_id))
    if not cur.rowcount: conn.close(); raise HTTPException(status_code=409,detail="Workflow cannot be cancelled")
    cancelled=_cancel_workflow_commands(conn,run_id)
    conn.execute("UPDATE workflow_runs SET result_json=? WHERE run_id=?",(json.dumps({"cancelled_commands":cancelled,"note":"Commands already RUNNING cannot be cancelled"}),run_id))
    workflow_event(conn,run_id,"CANCELLED",f"Workflow cancelled by {identity['display_name']}"); security_audit(conn,identity["principal_id"],"WORKFLOW_CANCELLED","SUCCESS",run_id,request_ip(request)); conn.commit(); out=dict(conn.execute("SELECT * FROM workflow_runs WHERE run_id=?",(run_id,)).fetchone()); conn.close(); return out

class IntegrationCreate(BaseModel):
    integration_id: str = Field(min_length=3,max_length=64)
    project_id: str
    name: str = Field(min_length=2,max_length=120)
    kind: str = "APPLICATION"
    version: str = ""
    endpoint: str = ""
    capabilities: list[str] = Field(default_factory=list)


class IntegrationEventInput(BaseModel):
    event_type: str = Field(min_length=2,max_length=80)
    severity: str = "INFO"
    topic: str = "general"
    latency_ms: int = Field(default=0,ge=0,le=600000)
    payload: dict[str,Any] = Field(default_factory=dict)
    health: int | None = Field(default=None,ge=0,le=100)
    status: str | None = None
    version: str | None = None


@app.get("/api/v1/integrations")
def integrations_list() -> dict[str,Any]:
    conn=db(); out=rows(conn,"SELECT * FROM integrations ORDER BY id"); routes=rows(conn,"SELECT * FROM integration_routes ORDER BY id"); events=rows(conn,"SELECT * FROM integration_events ORDER BY id DESC LIMIT 100"); conn.close(); return {"integrations":out,"routes":routes,"events":events}


@app.post("/api/v1/integrations")
def integration_create(payload: IntegrationCreate, request: Request) -> dict[str,Any]:
    iid=payload.integration_id.upper().strip(); conn=db()
    if not conn.execute("SELECT 1 FROM projects WHERE project_id=?",(payload.project_id,)).fetchone(): conn.close(); raise HTTPException(status_code=400,detail="Unknown project")
    try:
        conn.execute("INSERT INTO integrations(integration_id,project_id,name,kind,status,health,version,endpoint,capabilities_json,secret_version,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",(iid,payload.project_id,payload.name,payload.kind.upper(),"AWAITING_LINK",0,payload.version,payload.endpoint,json.dumps(payload.capabilities),1,utcnow()))
    except sqlite3.IntegrityError:
        conn.close(); raise HTTPException(status_code=409,detail="Integration ID already exists")
    security_audit(conn,request.state.identity["principal_id"],"INTEGRATION_CREATED","SUCCESS",iid,request_ip(request)); conn.commit(); row=dict(conn.execute("SELECT * FROM integrations WHERE integration_id=?",(iid,)).fetchone()); conn.close(); return row


@app.post("/api/v1/programs/link")
def program_link(payload: IntegrationCreate, request: Request) -> dict[str, Any]:
    """Prepare (or re-prepare) a program identity and return its one-time link contract."""
    iid = payload.integration_id.upper().strip()
    if not iid:
        raise HTTPException(status_code=422, detail="integration_id is required")
    capabilities = list(dict.fromkeys(str(item).strip() for item in payload.capabilities if str(item).strip()))
    conn = db()
    if not conn.execute("SELECT 1 FROM projects WHERE project_id=?", (payload.project_id,)).fetchone():
        conn.close(); raise HTTPException(status_code=400, detail="Unknown project")
    existing = conn.execute("SELECT * FROM integrations WHERE integration_id=?", (iid,)).fetchone()
    now = utcnow()
    if existing and existing["project_id"] != payload.project_id:
        conn.close(); raise HTTPException(status_code=409, detail="Integration ID is already bound to another project")
    if existing:
        conn.execute("""UPDATE integrations SET name=?,kind=?,version=?,endpoint=?,capabilities_json=?,
            status='AWAITING_LINK',health=0,last_seen=NULL,telemetry_json='{}' WHERE integration_id=?""",
            (payload.name.strip(), payload.kind.upper().strip() or "APPLICATION", payload.version.strip(), payload.endpoint.strip(), json.dumps(capabilities), iid))
        version = int(existing["secret_version"] or 1)
        audit_event = "PROGRAM_LINK_REPREPARED"
    else:
        conn.execute("""INSERT INTO integrations(integration_id,project_id,name,kind,status,health,version,endpoint,capabilities_json,secret_version,telemetry_json,created_at)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
            (iid, payload.project_id, payload.name.strip(), payload.kind.upper().strip() or "APPLICATION", "AWAITING_LINK", 0, payload.version.strip(), payload.endpoint.strip(), json.dumps(capabilities), 1, "{}", now))
        version = 1
        audit_event = "PROGRAM_LINK_PREPARED"
    security_audit(conn, request.state.identity["principal_id"], audit_event, "SUCCESS", iid, request_ip(request))
    row = dict(conn.execute("SELECT * FROM integrations WHERE integration_id=?", (iid,)).fetchone())
    conn.commit(); conn.close()
    secret = integration_secret(iid, version)
    return {
        "program": row,
        "credential": {"integration_id": iid, "secret_version": version, "secret": secret},
        "heartbeat_contract": {
            "method": "POST",
            "path": "/api/v1/integration-bus/events",
            "signature_operation": "events",
            "freshness_seconds": {"degraded_after": 30, "offline_after": 90},
            "payload": {
                "event_type": "HEARTBEAT",
                "topic": "integration.heartbeat",
                "severity": "INFO",
                "status": "ONLINE",
                "health": 100,
                "version": payload.version,
                "payload": {"telemetry": {"cpu": 0, "memory": 0, "disk": 0, "latency_ms": 0, "uptime_seconds": 0, "error_rate": 0, "queue_depth": 0}},
            },
        },
    }


@app.get("/api/v1/integrations/{integration_id}/credential")
def integration_credential(integration_id: str, request: Request) -> dict[str,Any]:
    if not has_permission(request.state.identity,"integrations.manage",3): raise HTTPException(status_code=403,detail="Integration management clearance required")
    conn=db(); row=conn.execute("SELECT integration_id,secret_version FROM integrations WHERE integration_id=?",(integration_id,)).fetchone(); conn.close()
    if not row: raise HTTPException(status_code=404,detail="Integration not found")
    return {"integration_id":row["integration_id"],"secret_version":row["secret_version"],"secret":integration_secret(row["integration_id"],int(row["secret_version"])),"warning":"Store this credential only in the integration's protected secret store."}


@app.post("/api/v1/integrations/{integration_id}/rotate")
def integration_rotate(integration_id: str, request: Request) -> dict[str,Any]:
    conn=db(); cur=conn.execute("UPDATE integrations SET secret_version=secret_version+1,status='AWAITING_LINK',health=0 WHERE integration_id=?",(integration_id,))
    if not cur.rowcount: conn.close(); raise HTTPException(status_code=404,detail="Integration not found")
    row=conn.execute("SELECT integration_id,secret_version FROM integrations WHERE integration_id=?",(integration_id,)).fetchone(); security_audit(conn,request.state.identity["principal_id"],"INTEGRATION_KEY_ROTATED","SUCCESS",integration_id,request_ip(request)); conn.commit(); conn.close(); return {"integration_id":integration_id,"secret_version":row["secret_version"],"secret":integration_secret(integration_id,int(row["secret_version"]))}


class IntegrationRouteCreate(BaseModel):
    from_integration: str
    to_integration: str
    topic: str
    direction: str = "EVENT"


@app.post("/api/v1/integration-routes")
def integration_route_create(payload: IntegrationRouteCreate, request: Request) -> dict[str,Any]:
    rid=f"BUS-{uuid.uuid4().hex[:8].upper()}"; conn=db()
    source=payload.from_integration.strip().upper(); target=payload.to_integration.strip().upper(); topic=payload.topic.strip()
    import re
    if payload.direction.upper() not in {"EVENT","CONTEXT"} or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,119}",topic):
        conn.close(); raise HTTPException(status_code=400,detail="Invalid route direction or topic")
    for endpoint in (source,target):
        if endpoint != "DPN-OC" and not conn.execute("SELECT 1 FROM integrations WHERE integration_id=?",(endpoint,)).fetchone():
            conn.close(); raise HTTPException(status_code=400,detail=f"Unknown integration route endpoint {endpoint}")
    if source == "DPN-OC":
        conn.close(); raise HTTPException(status_code=400,detail="Local Control Server event publishing is not configured")
    try:
        conn.execute("INSERT INTO integration_routes(route_id,from_integration,to_integration,topic,direction,status) VALUES(?,?,?,?,?,?)",(rid,source,target,topic,payload.direction.upper(),"STANDBY"))
    except sqlite3.IntegrityError:
        conn.close(); raise HTTPException(status_code=409,detail="An equivalent integration route already exists")
    security_audit(conn,request.state.identity["principal_id"],"INTEGRATION_ROUTE_CREATED","SUCCESS",f"{payload.from_integration}->{payload.to_integration} // {payload.topic}",request_ip(request)); conn.commit(); item=dict(conn.execute("SELECT * FROM integration_routes WHERE route_id=?",(rid,)).fetchone()); conn.close(); return item


@app.get("/api/v1/integration-routes")
def integration_routes_list() -> list[dict[str,Any]]:
    conn=db(); out=rows(conn,"SELECT * FROM integration_routes ORDER BY id"); conn.close(); return out


@app.post("/api/v1/integration-bus/events")
async def integration_bus_event(request: Request, x_dpn_integration_id: str = Header(default=""), x_dpn_timestamp: str = Header(default=""), x_dpn_nonce: str = Header(default=""), x_dpn_signature: str = Header(default="")) -> dict[str,Any]:
    body=await request.body(); conn=db(); ensure_delivery_schema(conn); integration=verify_integration_request(conn,x_dpn_integration_id,x_dpn_timestamp,x_dpn_nonce,x_dpn_signature,body)
    try:
        payload=IntegrationEventInput.model_validate_json(body)
    except Exception as exc:
        conn.rollback(); conn.close(); raise HTTPException(status_code=422,detail=f"Invalid integration event: {exc}")
    release_identity = None
    if isinstance(payload.payload, dict) and "release" in payload.payload:
        try:
            release_identity = _validated_runtime_release_identity(payload.payload.get("release"))
        except ValueError as exc:
            conn.rollback(); conn.close(); raise HTTPException(status_code=422, detail=f"Invalid release identity: {exc}")
    eid=f"IEV-{uuid.uuid4().hex[:12].upper()}"; now=utcnow(); severity=payload.severity.upper(); status=(payload.status or ("ONLINE" if payload.event_type.upper() in {"HEARTBEAT","HEALTH"} else integration["status"])).upper(); health=payload.health if payload.health is not None else (100 if status=="ONLINE" else integration["health"])
    conn.execute("INSERT INTO integration_events(event_id,integration_id,event_type,severity,topic,latency_ms,payload_json,created_at) VALUES(?,?,?,?,?,?,?,?)",(eid,x_dpn_integration_id,payload.event_type.upper(),severity,payload.topic,payload.latency_ms,json.dumps(payload.payload),now))
    telemetry = {}
    if isinstance(payload.payload, dict):
        telemetry = payload.payload.get("telemetry") or payload.payload.get("health_data") or {}
    if not isinstance(telemetry, dict):
        telemetry = {}
    if payload.event_type.upper() in {"HEARTBEAT", "HEALTH"}:
        telemetry = {**telemetry, "sampled_at": now}
    if telemetry:
        conn.execute("UPDATE integrations SET status=?,health=?,version=COALESCE(NULLIF(?,''),version),last_seen=?,telemetry_json=? WHERE integration_id=?",(status,max(0,min(100,int(health or 0))),payload.version or "",now,json.dumps(telemetry),x_dpn_integration_id))
    else:
        conn.execute("UPDATE integrations SET status=?,health=?,version=COALESCE(NULLIF(?,''),version),last_seen=? WHERE integration_id=?",(status,max(0,min(100,int(health or 0))),payload.version or "",now,x_dpn_integration_id))
    if status == "ONLINE":
        conn.execute("UPDATE alerts SET status='RESOLVED',acknowledged_at=? WHERE source=? AND status='OPEN'",(now,f"{x_dpn_integration_id}::heartbeat"))
    # Update matching bus routes and calculate rolling latency.
    matching=rows(conn,"SELECT * FROM integration_routes WHERE from_integration=? AND topic=?",(x_dpn_integration_id,payload.topic))
    for r in matching:
        count=int(r["event_count"] or 0); avg=float(r["avg_latency_ms"] or 0); new_avg=((avg*count)+payload.latency_ms)/(count+1)
        conn.execute("UPDATE integration_routes SET status='LIVE',event_count=?,avg_latency_ms=?,last_event_at=? WHERE route_id=?",(count+1,new_avg,now,r["route_id"]))
        # Control-server destinations are consumed locally; other signed
        # integrations receive the delivery through their inbox cursor.
        delivery_status = "CONSUMED" if r["to_integration"] == "DPN-OC" else "PENDING"
        conn.execute("INSERT OR IGNORE INTO integration_deliveries(delivery_id,route_id,event_id,from_integration,to_integration,status,created_at,acknowledged_at) VALUES(?,?,?,?,?,?,?,?)", (f"DEL-{uuid.uuid4().hex[:12].upper()}", r["route_id"], eid, r["from_integration"], r["to_integration"], delivery_status, now, now if delivery_status == "CONSUMED" else None))
    conn.execute("INSERT INTO events(event_type,source,message,created_at) VALUES(?,?,?,?)",("integration",x_dpn_integration_id,f"{payload.event_type.upper()} // {payload.topic}",now))
    if severity in {"CRITICAL","EMERGENCY"}:
        alert_source=f"{x_dpn_integration_id}::{payload.event_type.upper()}"
        if not conn.execute("SELECT 1 FROM alerts WHERE source=? AND status='OPEN'",(alert_source,)).fetchone():
            create_alert(conn,severity,f"{integration['name']} integration event",alert_source,str(payload.payload.get('message') or payload.topic)[:700])
    if release_identity and payload.event_type.upper() in {"HEARTBEAT", "HEALTH"}:
        managed = conn.execute(
            "SELECT repository_id FROM managed_repositories WHERE integration_id=?",
            (x_dpn_integration_id,),
        ).fetchone()
        if managed:
            deployment_id = str(telemetry.get("deployment_id") or x_dpn_integration_id)[:200]
            instance_id = str(telemetry.get("instance_id") or x_dpn_integration_id)[:200]
            record_deployment_identity(
                conn,
                {
                    "repository_id": managed["repository_id"],
                    "deployment_id": deployment_id,
                    "instance_id": instance_id,
                    "version": payload.version or integration["version"] or "",
                    "commit_sha": release_identity.get("commit_sha", ""),
                    "release_id": release_identity.get("release_id", ""),
                    "artifact_digest": release_identity.get("artifact_digest", ""),
                    "runtime_status": status,
                    "observed_at": now,
                    "metadata": {
                        "build_id": release_identity.get("build_id", ""),
                        "source": "integration-heartbeat",
                        "integration_id": x_dpn_integration_id,
                    },
                },
            )
    conn.commit(); conn.close(); return {"status":"accepted","event_id":eid,"integration_id":x_dpn_integration_id,"routes_updated":len(matching)}


@app.post("/api/v1/integration-bus/inbox")
async def integration_bus_inbox(request: Request, x_dpn_integration_id: str = Header(default=""), x_dpn_timestamp: str = Header(default=""), x_dpn_nonce: str = Header(default=""), x_dpn_signature: str = Header(default="")) -> dict[str,Any]:
    """Return and claim pending deliveries for the signed destination identity.

    Inbox reads are domain-separated from event publication and acknowledgements
    so a credential captured for one operation cannot be replayed for another.
    Claiming a row as DELIVERED makes repeated polls idempotent until the
    destination acknowledges it.
    """
    body = await request.body(); conn = db(); ensure_delivery_schema(conn)
    verify_integration_request(conn, x_dpn_integration_id, x_dpn_timestamp, x_dpn_nonce, x_dpn_signature, body, "inbox")
    try:
        parsed = json.loads(body or b"{}")
    except (TypeError, ValueError):
        conn.close(); raise HTTPException(status_code=422, detail="Inbox body must be valid JSON")
    if not isinstance(parsed, dict):
        conn.close(); raise HTTPException(status_code=422, detail="Inbox body must be an object")
    limit = max(1, min(int(parsed.get("limit", 100) or 100), 500))
    pending = rows(conn, "SELECT d.*,e.event_type,e.severity,e.topic,e.latency_ms,e.payload_json,e.created_at event_created_at FROM integration_deliveries d JOIN integration_events e ON e.event_id=d.event_id WHERE d.to_integration=? AND d.status='PENDING' ORDER BY d.created_at,d.delivery_id LIMIT ?", (x_dpn_integration_id, limit))
    deliveries=[]
    for item in pending:
        claimed = conn.execute("UPDATE integration_deliveries SET status='DELIVERED' WHERE delivery_id=? AND to_integration=? AND status='PENDING'", (item["delivery_id"], x_dpn_integration_id)).rowcount
        if not claimed:
            continue
        try: payload = json.loads(item["payload_json"] or "{}")
        except (TypeError, ValueError): payload = {}
        deliveries.append({"delivery_id":item["delivery_id"],"route_id":item["route_id"],"event_id":item["event_id"],"from_integration":item["from_integration"],"to_integration":item["to_integration"],"event_type":item["event_type"],"severity":item["severity"],"topic":item["topic"],"latency_ms":item["latency_ms"],"payload":payload,"created_at":item["event_created_at"],"status":"DELIVERED"})
    conn.commit(); conn.close(); return {"integration_id":x_dpn_integration_id,"deliveries":deliveries}


@app.post("/api/v1/integration-bus/ack")
async def integration_bus_ack(request: Request, x_dpn_integration_id: str = Header(default=""), x_dpn_timestamp: str = Header(default=""), x_dpn_nonce: str = Header(default=""), x_dpn_signature: str = Header(default="")) -> dict[str,Any]:
    """Acknowledge exactly one delivery for the signed destination identity."""
    body = await request.body(); conn = db(); ensure_delivery_schema(conn)
    verify_integration_request(conn, x_dpn_integration_id, x_dpn_timestamp, x_dpn_nonce, x_dpn_signature, body, "ack")
    try: parsed = json.loads(body or b"{}")
    except (TypeError, ValueError):
        conn.close(); raise HTTPException(status_code=422, detail="Acknowledgement body must be valid JSON")
    delivery_id = parsed.get("delivery_id") if isinstance(parsed, dict) else None
    if not isinstance(delivery_id, str) or not delivery_id.strip():
        conn.close(); raise HTTPException(status_code=422, detail="delivery_id is required")
    row = conn.execute("SELECT * FROM integration_deliveries WHERE delivery_id=?", (delivery_id.strip(),)).fetchone()
    if not row:
        conn.close(); raise HTTPException(status_code=404, detail="Delivery not found")
    if row["to_integration"] != x_dpn_integration_id:
        conn.close(); raise HTTPException(status_code=403, detail="Delivery is bound to another destination")
    if row["status"] == "CONSUMED":
        conn.close(); return {"status":"acknowledged","delivery_id":delivery_id.strip(),"idempotent":True}
    if row["status"] not in {"PENDING", "DELIVERED"}:
        conn.close(); raise HTTPException(status_code=409, detail=f"Delivery is in terminal state {row['status']}")
    conn.execute("UPDATE integration_deliveries SET status='CONSUMED',acknowledged_at=? WHERE delivery_id=? AND to_integration=?", (utcnow(), delivery_id.strip(), x_dpn_integration_id))
    conn.commit(); conn.close(); return {"status":"acknowledged","delivery_id":delivery_id.strip(),"idempotent":False}


@app.get("/api/v1/integration-bus/status")
def integration_bus_status() -> dict[str,Any]:
    conn=db(); integrations=rows(conn,"SELECT * FROM integrations ORDER BY id"); routes=rows(conn,"SELECT * FROM integration_routes ORDER BY id"); recent=rows(conn,"SELECT * FROM integration_events ORDER BY id DESC LIMIT 30"); programs, summary = integration_health_snapshot(conn); conn.close()
    return {"registered":len(integrations),"online":summary["online"],"routes":routes,"events":recent,"fabric_health":summary["fabric_health"],"programs":programs,"summary":summary}


def _validated_runtime_release_identity(value: Any) -> dict[str, str] | None:
    if value is None:
        return None
    if not isinstance(value, dict):
        raise ValueError("release identity must be an object")
    allowed = {"commit_sha", "release_id", "artifact_digest", "build_id"}
    unknown = sorted(set(value) - allowed)
    if unknown:
        raise ValueError(f"unsupported release identity field(s): {', '.join(unknown)}")
    normalized = {key: str(raw) for key, raw in value.items() if raw is not None and str(raw)}
    commit_sha = normalized.get("commit_sha")
    if commit_sha and (len(commit_sha) != 40 or any(ch not in "0123456789abcdefABCDEF" for ch in commit_sha)):
        raise ValueError("commit_sha must be a 40-character hexadecimal Git commit SHA")
    artifact_digest = normalized.get("artifact_digest")
    if artifact_digest:
        prefix = "sha256:"
        digest = artifact_digest[len(prefix):] if artifact_digest.startswith(prefix) else ""
        if len(digest) != 64 or any(ch not in "0123456789abcdefABCDEF" for ch in digest):
            raise ValueError("artifact_digest must be sha256:<64 hexadecimal characters>")
    for key in ("release_id", "build_id"):
        text = normalized.get(key)
        if text and (len(text) > 200 or any(ch in text for ch in "\r\n\0")):
            raise ValueError(f"{key} contains invalid characters or is too long")
    return normalized


def _deployment_release_trust(conn: sqlite3.Connection, deployment: dict[str, Any]) -> str:
    release_id = str(deployment.get("release_id") or "")
    if not release_id:
        return "UNKNOWN"
    release = conn.execute(
        "SELECT * FROM release_evidence WHERE repository_id=? AND release_id=?",
        (deployment["repository_id"], release_id),
    ).fetchone()
    if not release:
        return "UNKNOWN"
    evidence = dict(release)
    if evidence.get("state") != "PASS":
        return str(evidence.get("state") or "UNKNOWN")
    if deployment.get("commit_sha") and evidence.get("commit_sha") and deployment["commit_sha"] != evidence["commit_sha"]:
        return "FAIL"
    if deployment.get("artifact_digest") and evidence.get("artifact_digest") and deployment["artifact_digest"] != evidence["artifact_digest"]:
        return "FAIL"
    return "PASS"


def repository_security_detail(conn: sqlite3.Connection, product_id: str) -> dict[str, Any]:
    summary = next((item for item in repository_security_summary(conn) if item["product_id"] == product_id), None)
    if not summary:
        raise HTTPException(status_code=404, detail="Managed repository not found")
    releases = rows(
        conn,
        "SELECT * FROM release_evidence WHERE repository_id=? ORDER BY collected_at DESC, release_id DESC",
        (summary["repository_id"],),
    )
    deployments = rows(
        conn,
        "SELECT * FROM deployment_identities WHERE repository_id=? ORDER BY observed_at DESC, deployment_id",
        (summary["repository_id"],),
    )
    for deployment in deployments:
        deployment["release_trust"] = _deployment_release_trust(conn, deployment)
    exceptions = rows(
        conn,
        "SELECT * FROM repository_security_exceptions WHERE repository_id=? AND status='ACTIVE' ORDER BY expires_at",
        (summary["repository_id"],),
    )
    return {**summary, "releases": releases, "deployments": deployments, "exceptions": exceptions}


@app.get("/api/v1/repositories/security")
def repositories_security() -> dict[str, Any]:
    conn = db()
    repositories = repository_security_summary(conn)
    counts = {state: 0 for state in ("PASS", "WARNING", "FAIL", "UNKNOWN", "EXCEPTION_ACTIVE")}
    for repository in repositories:
        counts[repository["overall_state"]] = counts.get(repository["overall_state"], 0) + 1
    conn.close()
    return {"summary": {"repositories": len(repositories), "states": counts}, "repositories": repositories}


@app.post("/api/v1/repositories/security/refresh")
def repositories_security_refresh() -> dict[str, Any]:
    conn = db()
    try:
        return collect_all_managed_repositories(conn)
    finally:
        conn.close()


@app.get("/api/v1/repositories/security/{product_id}")
def repository_security_get(product_id: str) -> dict[str, Any]:
    conn = db()
    try:
        return repository_security_detail(conn, product_id)
    finally:
        conn.close()


@app.get("/api/v1/releases/trust/{product_id}")
def repository_release_trust(product_id: str) -> dict[str, Any]:
    conn = db()
    try:
        detail = repository_security_detail(conn, product_id)
        return {
            "product_id": product_id,
            "verified_release": detail["releases"][0] if detail["releases"] else None,
            "deployments": detail["deployments"],
        }
    finally:
        conn.close()


@app.get("/api/v1/health")
def health() -> dict[str, Any]:
    return {"status": "ONLINE", "service": "DPN Operational Control", "version": VERSION, "time": utcnow(), "instance_id": CONFIG["instance_id"]}


@app.get("/api/v1/operations/readiness")
def operations_readiness() -> dict[str, Any]:
    checks: list[dict[str, Any]] = []
    conn = db()
    try:
        conn.execute("SELECT 1").fetchone()
        checks.append({"id": "database", "name": "Database", "status": "PASS", "detail": "SQLite control database is reachable."})
        control = conn.execute("SELECT * FROM assets WHERE asset_id='DPN-CONTROL-SERVER'").fetchone()
        if control and str(control["status"]).upper() == "ONLINE":
            checks.append({"id": "control_server", "name": "Control Server telemetry", "status": "PASS", "detail": "Embedded control-server telemetry is current."})
        else:
            checks.append({"id": "control_server", "name": "Control Server telemetry", "status": "WARN", "detail": "Embedded control-server telemetry is not online."})
        agent_count = conn.execute("SELECT COUNT(*) FROM agent_identities WHERE status='ACTIVE'").fetchone()[0]
        checks.append({"id": "agents", "name": "Agent enrollment", "status": "PASS" if agent_count else "WARN", "detail": f"{agent_count} active endpoint agent identity(ies) enrolled." if agent_count else "No endpoint agents are enrolled yet."})
        integration_count = conn.execute("SELECT COUNT(*) FROM integrations").fetchone()[0]
        linked = conn.execute("SELECT COUNT(*) FROM integrations WHERE status='ONLINE'").fetchone()[0]
        checks.append({"id": "integrations", "name": "Integration Fabric", "status": "PASS" if integration_count and linked == integration_count else "WARN", "detail": f"{linked} of {integration_count} registered integrations reporting online."})
        workflow_enabled = bool(CONFIG.get("workflow_engine_enabled", True))
        checks.append({"id": "automation", "name": "Automation Fabric", "status": "PASS" if workflow_enabled else "WARN", "detail": "Workflow engine enabled." if workflow_enabled else "Workflow engine disabled by policy."})
        principal_count = conn.execute("SELECT COUNT(*) FROM principals WHERE status='ACTIVE'").fetchone()[0]
        checks.append({"id": "identity", "name": "Unified DPN Identity", "status": "PASS" if principal_count else "FAIL", "detail": f"{principal_count} active operator identity(ies)."})
    except Exception as exc:
        checks.append({"id": "database", "name": "Database", "status": "FAIL", "detail": f"Database readiness check failed: {exc}"})
    finally:
        conn.close()
    summary = {"passed": sum(c["status"] == "PASS" for c in checks), "warnings": sum(c["status"] == "WARN" for c in checks), "failed": sum(c["status"] == "FAIL" for c in checks)}
    return {"version": VERSION, "generated_at": utcnow(), "summary": summary, "checks": checks, "capabilities": {"identity": True, "topology": True, "agent_telemetry": True, "automation": bool(CONFIG.get("workflow_engine_enabled", True)), "integration_fabric": True}}


@app.get("/api/v1/runtime")
def runtime() -> dict[str, Any]:
    return {
        "mode": "control-server",
        "desktop_ready": True,
        "service_mode": "supported",
        "bind_default": CONFIG["bind_host"],
        "version": VERSION,
        "instance_id": CONFIG["instance_id"],
        "database_mode": CONFIG["database_mode"],
        "postgres_migration_prepared": CONFIG.get("postgres_migration_prepared", True),
        "data_dir": str(DATA_DIR),
    }


@app.get("/api/v1/bootstrap-agent")
def bootstrap_agent_info(request: Request) -> dict[str, Any]:
    client = request.client.host if request.client else ""
    if client not in {"127.0.0.1", "::1", "localhost"}:
        raise HTTPException(status_code=403, detail="Agent bootstrap secret is only available from the local Control Server.")
    bind_host = str(CONFIG["bind_host"])
    connect_host = "127.0.0.1" if bind_host in {"0.0.0.0", "::", "[::]"} else bind_host
    return {"server": f"http://{connect_host}:{CONFIG['bind_port']}", "agent_key": CONFIG["agent_key"], "warning": "Protect this key. Rotate it before exposing Operational Control beyond localhost."}


@app.websocket("/ws/ops")
async def ops_socket(ws: WebSocket) -> None:
    raw_token = ws.query_params.get("token", "")
    conn = db(); identity = session_identity(conn, raw_token) if raw_token else None; conn.close()
    if not identity:
        await ws.close(code=4401)
        return
    await ws.accept()
    try:
        while True:
            conn = db(); asset = conn.execute("SELECT cpu,memory,disk,network_rx_bps,network_tx_bps,last_seen FROM assets WHERE asset_id='DPN-CONTROL-SERVER'").fetchone(); latest_bus = conn.execute("SELECT event_id,integration_id,event_type,topic,severity,created_at FROM integration_events ORDER BY id DESC LIMIT 1").fetchone(); latest_workflow = conn.execute("SELECT event_id,run_id,event_type,message,created_at FROM workflow_events ORDER BY id DESC LIMIT 1").fetchone(); active_workflows = conn.execute("SELECT COUNT(*) FROM workflow_runs WHERE status IN ('RUNNING','WAITING_COMMAND','WAITING_APPROVAL','VERIFYING','BLOCKED')").fetchone()[0]; conn.close()
            await ws.send_text(json.dumps({"type": "pulse", "time": utcnow(), "control_server": dict(asset) if asset else None, "integration_event": dict(latest_bus) if latest_bus else None, "workflow_event": dict(latest_workflow) if latest_workflow else None, "active_workflows": active_workflows, "identity": {"principal_id": identity["principal_id"], "clearance": identity["clearance"]}}))
            import asyncio
            await asyncio.sleep(3)
    except WebSocketDisconnect:
        pass

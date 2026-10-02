import hashlib
import hmac
import json
import secrets
import time
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from app import main
from app.control_contract import ControlContract
from app.repository_security import upsert_managed_repository


@pytest.fixture
def database(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "control.db")
    main.init_db()
    conn = main.db()
    main.upsert_asset(conn, {"asset_id": "DPN-CONTROL-SERVER", "hostname": "control", "asset_type": "CONTROL_SERVER", "os_name": "Linux", "os_version": "test", "ip_address": "127.0.0.1", "status": "ONLINE", "health": 100, "last_seen": main.utcnow()})
    conn.commit()
    conn.close()
    yield main.db


def _manager():
    return SimpleNamespace(
        state=SimpleNamespace(identity={"principal_id": "manager", "display_name": "Manager", "clearance": 4, "permissions": ["*"]}),
        client=SimpleNamespace(host="127.0.0.1"),
    )


def _sign(integration_id, secret, body):
    timestamp = str(time.time())
    nonce = secrets.token_urlsafe(12)
    digest = hashlib.sha256(body).hexdigest()
    canonical = f"{integration_id}|{timestamp}|{nonce}|{digest}"
    signature = hmac.new(secret.encode(), canonical.encode(), hashlib.sha256).hexdigest()
    return {
        "X-DPN-Integration-ID": integration_id,
        "X-DPN-Timestamp": timestamp,
        "X-DPN-Nonce": nonce,
        "X-DPN-Signature": signature,
        "Content-Type": "application/json",
    }


def test_program_link_returns_signed_heartbeat_contract(database):
    result = main.program_link(
        main.IntegrationCreate(
            integration_id="INT-NEW-AI",
            project_id="DPN-PROJ-0007",
            name="DPN AI Edge",
            kind="AI",
            version="11.0.0",
            capabilities=["telemetry", "reasoning"],
        ),
        _manager(),
    )
    assert result["program"]["status"] == "AWAITING_LINK"
    assert result["credential"]["secret"]
    assert result["heartbeat_contract"]["freshness_seconds"]["offline_after"] == 90


def test_signed_heartbeat_populates_program_health_and_stale_state(database):
    conn = database()
    conn.execute(
        "INSERT INTO integrations(integration_id,project_id,name,kind,status,health,version,created_at) VALUES(?,?,?,?,?,?,?,?)",
        ("INT-HEALTH", "DPN-PROJ-0007", "DPN AI Health", "AI", "AWAITING_LINK", 0, "1.0.0", main.utcnow()),
    )
    conn.commit()
    secret = main.integration_secret("INT-HEALTH", 1)
    conn.close()

    body = json.dumps(
        {
            "event_type": "HEARTBEAT",
            "topic": "integration.heartbeat",
            "status": "ONLINE",
            "health": 93,
            "version": "1.2.3",
            "payload": {"telemetry": {"cpu": 17.5, "memory": 42.0, "queue_depth": 3}},
        }
    ).encode()
    response = TestClient(main.app).post("/api/v1/integration-bus/events", content=body, headers=_sign("INT-HEALTH", secret, body))
    assert response.status_code == 200, response.text

    conn = database()
    programs, summary = main.integration_health_snapshot(conn)
    current = next(p for p in programs if p["integration_id"] == "INT-HEALTH")
    assert current["status"] == "ONLINE"
    assert current["online"] is True
    assert current["health"] == 93
    assert current["telemetry"]["queue_depth"] == 3
    assert summary["online"] >= 1
    old = (datetime.now(timezone.utc) - timedelta(seconds=100)).isoformat()
    conn.execute("UPDATE integrations SET last_seen=? WHERE integration_id='INT-HEALTH'", (old,))
    conn.commit()
    programs, _ = main.integration_health_snapshot(conn)
    stale = next(p for p in programs if p["integration_id"] == "INT-HEALTH")
    assert stale["status"] == "OFFLINE"
    assert stale["online"] is False
    conn.close()


def test_signed_heartbeat_release_identity_records_observed_deployment_only(database):
    conn = database()
    conn.execute(
        "INSERT INTO integrations(integration_id,project_id,name,kind,status,health,version,created_at) VALUES(?,?,?,?,?,?,?,?)",
        ("INT-RELEASE", "DPN-PROJ-0007", "Release Identity Probe", "APPLICATION", "AWAITING_LINK", 0, "1.0.0", main.utcnow()),
    )
    contract = ControlContract.model_validate(
        {
            "schema_version": "1.0",
            "product_id": "DPN-RELEASE-PROBE",
            "name": "DPN Release Probe",
            "repository": {
                "full_name": "DevelopPioneerNavigate/DPN-Release-Probe",
                "default_branch": "main",
            },
            "security": {"tier": "A", "required_gates": ["ci"]},
            "runtime": {
                "mode": "persistent-service",
                "integration_id": "INT-RELEASE",
                "version_source": "package",
                "capabilities": ["health_check"],
                "telemetry": ["health", "release"],
            },
            "release": {
                "artifact_types": ["source"],
                "requires_sbom": True,
                "requires_provenance": True,
            },
            "ownership": {"owner": "DPN Technology"},
        }
    )
    upsert_managed_repository(conn, contract)
    secret = main.integration_secret("INT-RELEASE", 1)
    conn.close()

    body = json.dumps(
        {
            "event_type": "HEARTBEAT",
            "topic": "integration.heartbeat",
            "status": "ONLINE",
            "health": 98,
            "version": "1.2.3",
            "payload": {
                "telemetry": {
                    "instance_id": "RELEASE-PROBE-01",
                    "deployment_id": "RELEASE-PROBE-PROD",
                },
                "release": {
                    "commit_sha": "a" * 40,
                    "release_id": "v1.2.3",
                    "artifact_digest": "sha256:" + "b" * 64,
                    "build_id": "build-123",
                },
            },
        }
    ).encode()
    response = TestClient(main.app).post(
        "/api/v1/integration-bus/events",
        content=body,
        headers=_sign("INT-RELEASE", secret, body),
    )
    assert response.status_code == 200, response.text

    conn = database()
    deployment = conn.execute(
        "SELECT * FROM deployment_identities WHERE repository_id='DPN-RELEASE-PROBE'"
    ).fetchone()
    assert deployment is not None
    assert deployment["deployment_id"] == "RELEASE-PROBE-PROD"
    assert deployment["instance_id"] == "RELEASE-PROBE-01"
    assert deployment["runtime_status"] == "ONLINE"
    assert deployment["release_id"] == "v1.2.3"
    assert deployment["commit_sha"] == "a" * 40
    assert deployment["artifact_digest"] == "sha256:" + "b" * 64
    assert conn.execute(
        "SELECT COUNT(*) FROM release_evidence WHERE repository_id='DPN-RELEASE-PROBE'"
    ).fetchone()[0] == 0
    conn.close()

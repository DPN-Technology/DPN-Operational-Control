import hashlib
import hmac
import json
import secrets
import time
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app import main


@pytest.fixture
def database(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "control.db")
    main.init_db()
    conn = main.db()
    main.upsert_asset(conn, {"asset_id": "DPN-CONTROL-SERVER", "hostname": "control", "asset_type": "CONTROL_SERVER", "os_name": "Linux", "os_version": "test", "ip_address": "127.0.0.1", "status": "ONLINE", "health": 100, "last_seen": main.utcnow()})
    conn.commit(); conn.close()
    yield main.db


def workflow_command(conn, workflow_id="WF-CHANGE-VALIDATION"):
    run_id = main.start_workflow(conn, workflow_id, "MANUAL", "", {"asset_id": "DPN-CONTROL-SERVER"}, "starter")
    main.process_workflow_runs(conn)  # snapshot
    main.process_workflow_runs(conn)  # queue
    command = conn.execute("SELECT * FROM commands WHERE requested_by='SYS-AUTOMATION' ORDER BY id DESC LIMIT 1").fetchone()
    assert command is not None
    return run_id, command["command_id"]


def manager():
    return SimpleNamespace(state=SimpleNamespace(identity={"principal_id": "manager", "display_name": "Manager", "clearance": 4, "permissions": ["*"]}), client=SimpleNamespace(host="127.0.0.1"))


def test_cancel_revokes_queued_workflow_command(database, monkeypatch):
    conn = database()
    run_id, command_id = workflow_command(conn)
    conn.commit()
    monkeypatch.setattr(main, "has_permission", lambda *args: True)
    main.workflow_cancel(run_id, manager())
    assert database().execute("SELECT status FROM commands WHERE command_id=?", (command_id,)).fetchone()[0] == "CANCELLED"


def test_timeout_revokes_queued_workflow_command(database):
    conn = database()
    run_id, command_id = workflow_command(conn)
    old = (datetime.now(timezone.utc) - timedelta(minutes=10)).isoformat()
    conn.execute("UPDATE workflow_step_runs SET started_at=? WHERE run_id=? AND step_id='WFS-VAL-02'", (old, run_id))
    main.process_workflow_runs(conn)
    assert conn.execute("SELECT status FROM commands WHERE command_id=?", (command_id,)).fetchone()[0] == "CANCELLED"
    conn.close()


def test_terminal_run_cannot_be_approved(database, monkeypatch):
    conn = database()
    run_id = main.start_workflow(conn, "WF-HOST-RECOVERY", "MANUAL", "", {"asset_id": "DPN-CONTROL-SERVER"}, "starter")
    conn.execute("UPDATE workflow_runs SET current_step=(SELECT step_order FROM workflow_steps WHERE workflow_id='WF-HOST-RECOVERY' AND action_type='WAIT_APPROVAL'),status='CANCELLED' WHERE run_id=?", (run_id,))
    conn.commit(); conn.close()
    monkeypatch.setattr(main, "has_permission", lambda *args: True)
    with pytest.raises(HTTPException) as exc:
        main.workflow_approve(run_id, manager())
    assert exc.value.status_code == 409
    assert database().execute("SELECT status FROM workflow_runs WHERE run_id=?", (run_id,)).fetchone()[0] == "CANCELLED"


def test_continue_failure_remains_visible_in_completed_result(database):
    conn = database()
    run_id = main.start_workflow(conn, "WF-CRITICAL-RESPONSE", "MANUAL", "", {}, "starter")
    for _ in range(7):
        main.process_workflow_runs(conn)
    run = conn.execute("SELECT * FROM workflow_runs WHERE run_id=?", (run_id,)).fetchone()
    assert run["status"] == "COMPLETED"
    result = json.loads(run["result_json"])
    assert result["warnings"]
    assert any(w["step_id"] == "WFS-CRIT-05" for w in result["warnings"])
    conn.close()


def test_verify_health_rejects_stale_telemetry(database):
    conn = database()
    run_id = main.start_workflow(conn, "WF-CHANGE-VALIDATION", "MANUAL", "", {"asset_id": "DPN-CONTROL-SERVER"}, "starter")
    conn.execute("UPDATE workflow_runs SET current_step=3 WHERE run_id=?", (run_id,))
    conn.execute("UPDATE assets SET status='ONLINE', health=100, last_seen=? WHERE asset_id='DPN-CONTROL-SERVER'", ((datetime.now(timezone.utc)-timedelta(minutes=10)).isoformat(),))
    main.process_workflow_runs(conn)
    assert conn.execute("SELECT status FROM workflow_runs WHERE run_id=?", (run_id,)).fetchone()[0] == "VERIFYING"
    conn.close()


def sign(integration_id, secret, body, operation="events"):
    timestamp = str(time.time())
    nonce = secrets.token_urlsafe(12)
    digest = hashlib.sha256(body).hexdigest()
    canonical = f"{integration_id}|{timestamp}|{nonce}|{digest}" if operation == "events" else f"{integration_id}|{timestamp}|{nonce}|{operation}|{digest}"
    signature = hmac.new(secret.encode(), canonical.encode(), hashlib.sha256).hexdigest()
    return {"X-DPN-Integration-ID": integration_id, "X-DPN-Timestamp": timestamp, "X-DPN-Nonce": nonce, "X-DPN-Signature": signature, "Content-Type": "application/json"}


@pytest.fixture
def bus(database):
    conn = database()
    for iid in ("INT-SOURCE", "INT-SINK", "DPN-OC"):
        conn.execute("INSERT INTO integrations(integration_id,project_id,name,kind,status,health,created_at) VALUES(?,?,?,?,?,?,?)", (iid, "PRJ-DPN", iid, "APPLICATION", "ONLINE", 100, main.utcnow()))
    conn.execute("INSERT INTO integration_routes(route_id,from_integration,to_integration,topic,direction,status) VALUES(?,?,?,?,?,?)", ("BUS-TEST", "INT-SOURCE", "INT-SINK", "operations.alerts", "EVENT", "STANDBY"))
    conn.execute("INSERT INTO integration_routes(route_id,from_integration,to_integration,topic,direction,status) VALUES(?,?,?,?,?,?)", ("BUS-LOCAL", "INT-SOURCE", "DPN-OC", "operations.alerts", "EVENT", "STANDBY"))
    conn.commit(); conn.close()
    return TestClient(main.app)


def test_signed_inbox_ack_bound_to_destination_and_operation(bus, database):
    source_secret = main.integration_secret("INT-SOURCE", 1)
    sink_secret = main.integration_secret("INT-SINK", 1)
    body = json.dumps({"event_type": "NOTICE", "topic": "operations.alerts", "payload": {"message": "one"}}).encode()
    published = bus.post("/api/v1/integration-bus/events", content=body, headers=sign("INT-SOURCE", source_secret, body))
    assert published.status_code == 200, published.text
    event_id = published.json()["event_id"]
    inbox_body = b'{}'
    inbox_headers = sign("INT-SINK", sink_secret, inbox_body)
    assert bus.post("/api/v1/integration-bus/ack", content=inbox_body, headers=sign("INT-SINK", sink_secret, inbox_body, "inbox")).status_code == 401
    inbox = bus.post("/api/v1/integration-bus/inbox", content=inbox_body, headers=sign("INT-SINK", sink_secret, inbox_body, "inbox"))
    assert inbox.status_code == 200, inbox.text
    delivery = next(d for d in inbox.json()["deliveries"] if d["event_id"] == event_id)
    assert delivery["payload"] == {"message": "one"}
    assert delivery["from_integration"] == "INT-SOURCE"
    ack_body = json.dumps({"delivery_id": delivery["delivery_id"]}).encode()
    assert bus.post("/api/v1/integration-bus/ack", content=ack_body, headers=sign("INT-SOURCE", source_secret, ack_body, "ack")).status_code == 403
    response = bus.post("/api/v1/integration-bus/ack", content=ack_body, headers=sign("INT-SINK", sink_secret, ack_body, "ack"))
    assert response.status_code == 200, response.text
    assert bus.post("/api/v1/integration-bus/inbox", content=inbox_body, headers=sign("INT-SINK", sink_secret, inbox_body, "inbox")).json()["deliveries"] == []
    conn = database()
    assert conn.execute("SELECT status FROM integration_deliveries WHERE route_id='BUS-LOCAL' AND event_id=?", (event_id,)).fetchone()[0] == "CONSUMED"
    conn.close()


def test_route_validation_rejects_unknown_destination_and_direction(database):
    req = manager()
    for target, direction in (("UNKNOWN", "EVENT"), ("INT-SINK", "EXECUTE")):
        with pytest.raises(HTTPException) as exc:
            main.integration_route_create(main.IntegrationRouteCreate(from_integration="INT-SOURCE", to_integration=target, topic="operations.alerts", direction=direction), req)
        assert exc.value.status_code == 400

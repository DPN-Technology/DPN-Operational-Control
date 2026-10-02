import pytest
from fastapi.testclient import TestClient

from app import main
from app.repository_security import record_deployment_identity, record_release_evidence


@pytest.fixture
def api(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "repository-security.db")
    monkeypatch.setattr(main, "IDENTITY_PRIVATE_KEY_PATH", tmp_path / "identity_key.pem")
    monkeypatch.setattr(main, "IDENTITY_PUBLIC_KEY_PATH", tmp_path / "identity_pub.pem")
    main.init_db()
    client = TestClient(main.app)
    response = client.post(
        "/api/v1/setup/bootstrap",
        json={"username": "executive", "password": "starting-password-123"},
    )
    assert response.status_code == 200, response.text
    token = response.json()["token"]
    with main.db() as conn:
        conn.execute(
            "UPDATE credentials SET mfa_enabled=1,mfa_secret=? WHERE principal_id='USR-EXEC-01'",
            ("JBSWY3DPEHPK3PXP",),
        )
        registered = conn.execute(
            "SELECT product_id,full_name FROM managed_repositories WHERE product_id='DPN-OPERATIONAL-CONTROL'"
        ).fetchone()
        assert registered is not None
        assert registered["full_name"] == "DevelopPioneerNavigate/DPN-Operational-Control"
    client.headers["Authorization"] = f"Bearer {token}"
    return client


def observer_token(client):
    created = client.post(
        "/api/v1/identity/principals",
        json={
            "username": "repository-observer",
            "display_name": "Repository Observer",
            "password": "observer-password-123",
            "role_ids": ["ROLE-OBSERVER"],
        },
    )
    assert created.status_code == 200, created.text
    login = client.post(
        "/api/v1/auth/login",
        json={"username": "repository-observer", "password": "observer-password-123"},
    )
    assert login.status_code == 200, login.text
    token = login.json()["token"]
    if login.json()["identity"]["must_change_password"]:
        changed = client.post(
            "/api/v1/auth/change-password",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "current_password": "observer-password-123",
                "new_password": "observer-password-updated-123",
            },
        )
        assert changed.status_code == 200, changed.text
    return token


def test_repository_security_reads_require_auth_but_allow_observer(api):
    assert api.get("/api/v1/repositories/security", headers={"Authorization": ""}).status_code == 401

    headers = {"Authorization": f"Bearer {observer_token(api)}"}
    response = api.get("/api/v1/repositories/security", headers=headers)

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["summary"]["repositories"] >= 1
    current = next(item for item in body["repositories"] if item["product_id"] == "DPN-OPERATIONAL-CONTROL")
    assert current["overall_state"] == "UNKNOWN"


def test_repository_refresh_requires_security_administrator(api):
    headers = {"Authorization": f"Bearer {observer_token(api)}"}
    denied = api.post("/api/v1/repositories/security/refresh", headers=headers)
    assert denied.status_code == 403

    allowed = api.post("/api/v1/repositories/security/refresh")
    assert allowed.status_code == 200, allowed.text
    assert allowed.json()["repositories"] >= 1


def test_repository_detail_keeps_runtime_and_release_trust_separate(api):
    with main.db() as conn:
        record_deployment_identity(
            conn,
            {
                "repository_id": "DPN-OPERATIONAL-CONTROL",
                "deployment_id": "DPN-OC-PROD",
                "instance_id": "DPN-OC-01",
                "version": "9.9.9",
                "commit_sha": "9" * 40,
                "release_id": "v9.9.9",
                "artifact_digest": "sha256:" + "9" * 64,
                "runtime_status": "ONLINE",
                "observed_at": "2026-10-02T16:00:00+00:00",
            },
        )

    detail = api.get("/api/v1/repositories/security/DPN-OPERATIONAL-CONTROL")
    assert detail.status_code == 200, detail.text
    deployment = detail.json()["deployments"][0]
    assert deployment["runtime_status"] == "ONLINE"
    assert deployment["release_trust"] == "UNKNOWN"


def test_verified_release_trust_is_reported_without_overwriting_runtime_status(api):
    with main.db() as conn:
        release = record_release_evidence(
            conn,
            {
                "repository_id": "DPN-OPERATIONAL-CONTROL",
                "release_id": "v0.14.0",
                "version": "0.14.0",
                "commit_sha": "a" * 40,
                "artifact_digest": "sha256:" + "1" * 64,
                "sbom_digest": "sha256:" + "2" * 64,
                "provenance_ref": "attestation:123",
                "state": "PASS",
                "collected_at": "2026-10-02T16:00:00+00:00",
            },
        )
        record_deployment_identity(
            conn,
            {
                "repository_id": "DPN-OPERATIONAL-CONTROL",
                "deployment_id": "DPN-OC-PROD",
                "instance_id": "DPN-OC-01",
                "version": "0.14.0",
                "commit_sha": "a" * 40,
                "release_id": release["release_id"],
                "artifact_digest": release["artifact_digest"],
                "runtime_status": "ONLINE",
                "observed_at": "2026-10-02T16:05:00+00:00",
            },
        )

    trust = api.get("/api/v1/releases/trust/DPN-OPERATIONAL-CONTROL")
    assert trust.status_code == 200, trust.text
    body = trust.json()
    assert body["verified_release"]["state"] == "PASS"
    assert body["deployments"][0]["runtime_status"] == "ONLINE"
    assert body["deployments"][0]["release_trust"] == "PASS"

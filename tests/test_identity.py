import json
import jwt

import pytest
from fastapi.testclient import TestClient

from app import main


@pytest.fixture
def identity_api(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "identity.db")
    monkeypatch.setattr(main, "IDENTITY_PRIVATE_KEY_PATH", tmp_path / "identity_key.pem")
    monkeypatch.setattr(main, "IDENTITY_PUBLIC_KEY_PATH", tmp_path / "identity_pub.pem")
    main.init_db()
    client = TestClient(main.app)
    response = client.post("/api/v1/setup/bootstrap", json={"username": "executive", "password": "starting-password-123"})
    assert response.status_code == 200, response.text
    token = response.json()["token"]
    with main.db() as conn:
        conn.execute("UPDATE credentials SET mfa_enabled=1,mfa_secret=? WHERE principal_id='USR-EXEC-01'", ("JBSWY3DPEHPK3PXP",))
    client.headers["Authorization"] = f"Bearer {token}"
    return client


def _create_user(client, role="ROLE-OBSERVER", name="observer"):
    response = client.post("/api/v1/identity/principals", json={"username": name, "display_name": name.title(), "password": "observer-password-123", "role_ids": [role]})
    assert response.status_code == 200, response.text
    return response.json()["principal_id"]


def _user_token(client, name="observer", password="observer-password-123", complete_setup=True):
    response = client.post("/api/v1/auth/login", json={"username": name, "password": password})
    assert response.status_code == 200, response.text
    token = response.json()["token"]
    if complete_setup and response.json()["identity"]["must_change_password"]:
        changed = client.post("/api/v1/auth/change-password", headers={"Authorization": f"Bearer {token}"}, json={"current_password": password, "new_password": "updated-password-123"})
        assert changed.status_code == 200, changed.text
    return token


def test_role_and_group_grants_survive_restart(identity_api):
    client = identity_api
    assert client.patch("/api/v1/identity/roles/ROLE-ANALYST", json={"permissions": ["assets.read"]}).status_code == 200
    assert client.patch("/api/v1/identity/groups/GRP-DEV", json={"role_ids": []}).status_code == 200
    main.init_db()
    with main.db() as conn:
        assert json.loads(conn.execute("SELECT permissions_json FROM roles WHERE role_id='ROLE-ANALYST'").fetchone()[0]) == ["assets.read"]
        assert not conn.execute("SELECT 1 FROM identity_group_roles WHERE group_id='GRP-DEV'").fetchone()


def test_disabled_group_does_not_grant_its_roles(identity_api):
    client = identity_api
    pid = _create_user(client)
    with main.db() as conn:
        conn.execute("INSERT INTO identity_group_members(group_id,principal_id) VALUES('GRP-OPS',?)", (pid,))
        conn.execute("UPDATE identity_groups SET status='DISABLED' WHERE group_id='GRP-OPS'")
        permissions, clearance, roles = main.permissions_for_principal(conn, pid)
    assert "ROLE-OPS" not in roles
    assert clearance == 1
    assert "services.manage" not in permissions


def test_cannot_remove_last_active_identity_administrator_via_roles_or_group(identity_api):
    client = identity_api
    # The direct role may be removed while the same role is inherited via the group.
    assert client.patch("/api/v1/identity/principals/USR-EXEC-01/roles", json={"role_ids": []}).status_code == 200
    response = client.patch("/api/v1/identity/groups/GRP-EXEC", json={"member_ids": [], "role_ids": []})
    assert response.status_code == 409, response.text
    assert client.get("/api/v1/identity").status_code == 200


def test_forced_password_change_blocks_other_actions(identity_api):
    client = identity_api
    pid = _create_user(client)
    assert client.post(f"/api/v1/identity/principals/{pid}/reset-password", json={"new_password": "new-password-123", "must_change": True}).status_code == 200
    token = _user_token(client, password="new-password-123", complete_setup=False)
    headers = {"Authorization": f"Bearer {token}"}
    assert client.get("/api/v1/auth/me", headers=headers).status_code == 200
    assert client.get("/api/v1/projects", headers=headers).status_code == 403
    assert client.post("/api/v1/auth/change-password", json={"current_password": "new-password-123", "new_password": "changed-password-123"}, headers=headers).status_code == 200
    assert client.get("/api/v1/projects", headers=headers).status_code == 200


def test_mfa_reenrollment_does_not_disable_current_factor(identity_api):
    client = identity_api
    assert client.post("/api/v1/auth/mfa/setup", json={"password": "starting-password-123"}).status_code == 200
    with main.db() as conn:
        assert conn.execute("SELECT mfa_enabled FROM credentials WHERE principal_id='USR-EXEC-01'").fetchone()[0] == 1


def test_runtime_identity_metadata_uses_canonical_version(identity_api):
    setup = identity_api.get("/api/v1/setup/status")
    assert setup.status_code == 200
    assert setup.json()["version"] == main.VERSION
    discovery = identity_api.get("/api/v1/identity/discovery")
    assert discovery.status_code == 200
    assert discovery.json()["version"] == main.VERSION


def test_identity_and_security_reads_require_administrator(identity_api):
    client = identity_api
    _create_user(client)
    headers = {"Authorization": f"Bearer {_user_token(client)}"}
    for path in ("/api/v1/identity", "/api/v1/identity/authority", "/api/v1/security/audit", "/api/v1/integrations/INT-ECS/credential"):
        assert client.get(path, headers=headers).status_code == 403, path


def test_device_code_rejects_unregistered_scopes(identity_api):
    response = identity_api.post("/api/v1/identity/clients", json={"name": "Test device", "client_type": "PUBLIC", "scopes": ["operations.read"]})
    cid = response.json()["client_id"]
    denied = identity_api.post("/api/v1/oauth/device/code", json={"client_id": cid, "scope": "operations.write offline_access"})
    assert denied.status_code == 403, denied.text


def test_public_authorization_code_requires_pkce(identity_api):
    created = identity_api.post("/api/v1/identity/clients", json={"name": "Public app", "client_type": "PUBLIC", "scopes": ["openid"], "redirect_uris": ["http://localhost:9000/callback"]})
    cid = created.json()["client_id"]
    response = identity_api.post("/api/v1/oauth/authorize", json={"client_id": cid, "redirect_uri": "http://localhost:9000/callback", "scope": "openid"})
    assert response.status_code == 400, response.text


def test_refresh_token_is_bound_to_client_on_revocation(identity_api):
    client = identity_api
    first = client.post("/api/v1/identity/clients", json={"name": "First confidential", "scopes": ["offline_access"], "redirect_uris": ["http://localhost:9000/callback"]}).json()
    second = client.post("/api/v1/identity/clients", json={"name": "Second confidential", "scopes": ["offline_access"]}).json()
    authorize = client.post("/api/v1/oauth/authorize", json={"client_id": first["client_id"], "redirect_uri": "http://localhost:9000/callback", "scope": "offline_access"})
    assert authorize.status_code == 200, authorize.text
    exchange = client.post("/api/v1/oauth/token", json={"grant_type": "authorization_code", "client_id": first["client_id"], "client_secret": first["client_secret"], "code": authorize.json()["code"], "redirect_uri": "http://localhost:9000/callback"})
    assert exchange.status_code == 200, exchange.text
    refresh = exchange.json()["refresh_token"]
    assert client.post("/api/v1/oauth/revoke", json={"token": refresh, "client_id": second["client_id"], "client_secret": second["client_secret"]}).status_code == 200
    still_valid = client.post("/api/v1/oauth/token", json={"grant_type": "refresh_token", "client_id": first["client_id"], "client_secret": first["client_secret"], "refresh_token": refresh})
    assert still_valid.status_code == 200, still_valid.text


def test_disabled_identity_tokens_are_inactive(identity_api):
    client = identity_api
    pid = _create_user(client)
    issued = client.post("/api/v1/identity/clients", json={"name": "Probe client", "scopes": ["operations.read"], "redirect_uris": ["http://localhost:9000/callback"]}).json()
    authorization = client.post("/api/v1/oauth/authorize", json={"client_id": issued["client_id"], "redirect_uri": "http://localhost:9000/callback", "scope": "operations.read"})
    exchange = client.post("/api/v1/oauth/token", json={"grant_type": "authorization_code", "client_id": issued["client_id"], "client_secret": issued["client_secret"], "code": authorization.json()["code"], "redirect_uri": "http://localhost:9000/callback"})
    token = exchange.json()["access_token"]
    assert client.patch("/api/v1/identity/principals/USR-EXEC-01/status", json={"status": "DISABLED"}).status_code == 409
    with main.db() as conn:
        conn.execute("UPDATE principals SET status='DISABLED' WHERE principal_id='USR-EXEC-01'")
    probe = client.post("/api/v1/oauth/introspect", json={"token": token, "client_id": issued["client_id"], "client_secret": issued["client_secret"]})
    assert probe.json() == {"active": False}


def test_oauth_tokens_only_contain_claims_requested_by_scopes(identity_api):
    client = identity_api
    registered = client.post("/api/v1/identity/clients", json={"name": "Scoped claims", "scopes": ["operations.read"], "redirect_uris": ["http://localhost:9000/callback"]}).json()
    authorization = client.post("/api/v1/oauth/authorize", json={"client_id": registered["client_id"], "redirect_uri": "http://localhost:9000/callback", "scope": "openid operations.read"})
    exchange = client.post("/api/v1/oauth/token", json={"grant_type": "authorization_code", "client_id": registered["client_id"], "client_secret": registered["client_secret"], "code": authorization.json()["code"], "redirect_uri": "http://localhost:9000/callback"})
    assert exchange.status_code == 200, exchange.text
    access = jwt.decode(exchange.json()["access_token"], options={"verify_signature": False})
    identity = jwt.decode(exchange.json()["id_token"], options={"verify_signature": False})
    assert "groups" not in identity and "roles" not in identity and "clearance" not in identity
    assert "groups" not in access and "roles" not in access and "clearance" not in access
    assert identity["token_use"] == "id"
    assert access["token_use"] == "access"
    probe = client.post("/api/v1/oauth/introspect", json={"token": exchange.json()["id_token"], "client_id": registered["client_id"], "client_secret": registered["client_secret"]})
    assert probe.json() == {"active": False}


def test_revoked_access_token_is_inactive(identity_api):
    client = identity_api
    registered = client.post("/api/v1/identity/clients", json={"name": "Access revocation", "scopes": ["operations.read"], "redirect_uris": ["http://localhost:9000/callback"]}).json()
    authorization = client.post("/api/v1/oauth/authorize", json={"client_id": registered["client_id"], "redirect_uri": "http://localhost:9000/callback", "scope": "operations.read"})
    exchange = client.post("/api/v1/oauth/token", json={"grant_type": "authorization_code", "client_id": registered["client_id"], "client_secret": registered["client_secret"], "code": authorization.json()["code"], "redirect_uri": "http://localhost:9000/callback"})
    token = exchange.json()["access_token"]
    credentials = {"client_id": registered["client_id"], "client_secret": registered["client_secret"]}
    assert client.post("/api/v1/oauth/introspect", json={"token": token, **credentials}).json()["active"] is True
    assert client.post("/api/v1/oauth/revoke", json={"token": token, **credentials}).status_code == 200
    assert client.post("/api/v1/oauth/introspect", json={"token": token, **credentials}).json() == {"active": False}


def test_initial_password_must_be_changed_and_legacy_key_is_privileged(identity_api):
    client = identity_api
    _create_user(client)
    token = _user_token(client, complete_setup=False)
    headers = {"Authorization": f"Bearer {token}"}
    assert client.get("/api/v1/bootstrap-agent", headers=headers).status_code == 403
    response = client.post("/api/v1/auth/change-password", headers=headers, json={"current_password": "observer-password-123", "new_password": "updated-password-123"})
    assert response.status_code == 200
    assert client.get("/api/v1/bootstrap-agent", headers=headers).status_code == 403


def test_integration_bus_status_requires_session(identity_api):
    assert identity_api.get("/api/v1/integration-bus/status", headers={"Authorization": ""}).status_code == 401


def test_security_policy_boolean_values_are_parsed_strictly(identity_api):
    response = identity_api.patch("/api/v1/security/policies/legacy_agent_key_enabled", json={"value": "false"})
    assert response.status_code == 200, response.text
    assert response.json()["policies"]["legacy_agent_key_enabled"] is False

    response = identity_api.patch("/api/v1/security/policies/legacy_agent_key_enabled", json={"value": "true"})
    assert response.status_code == 200, response.text
    assert response.json()["policies"]["legacy_agent_key_enabled"] is True

    assert identity_api.patch("/api/v1/security/policies/legacy_agent_key_enabled", json={"value": "not-a-boolean"}).status_code == 400

import sqlite3

import pytest

from app.control_contract import ControlContract


def module():
    from app import repository_security
    return repository_security


def contract(product_id="DPN-OPERATIONAL-CONTROL", full_name="DevelopPioneerNavigate/DPN-Operational-Control", gates=None):
    return ControlContract.model_validate(
        {
            "schema_version": "1.0",
            "product_id": product_id,
            "name": product_id,
            "repository": {"full_name": full_name, "default_branch": "main"},
            "security": {"tier": "A", "required_gates": gates or ["ci", "sast", "secret_scan"]},
            "runtime": {
                "mode": "persistent-service",
                "integration_id": "DPN-OC",
                "version_source": "app.main.VERSION",
                "capabilities": ["health_check"],
                "telemetry": ["health", "release"],
            },
            "release": {"artifact_types": ["source"], "requires_sbom": True, "requires_provenance": True},
            "ownership": {"owner": "DPN Technology", "third_party_licenses": "THIRD_PARTY_LICENSES.md"},
        }
    )


@pytest.fixture
def conn():
    connection = sqlite3.connect(":memory:")
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys=ON")
    module().initialize_repository_security_schema(connection)
    yield connection
    connection.close()


def test_repository_registration_is_idempotent_and_identity_conflicts_are_rejected(conn):
    security = module()
    first = security.upsert_managed_repository(conn, contract())
    second = security.upsert_managed_repository(conn, contract())

    assert first["repository_id"] == "DPN-OPERATIONAL-CONTROL"
    assert second["repository_id"] == first["repository_id"]
    assert conn.execute("SELECT COUNT(*) FROM managed_repositories").fetchone()[0] == 1

    with pytest.raises(ValueError, match="product_id"):
        security.upsert_managed_repository(
            conn,
            contract(full_name="DevelopPioneerNavigate/Other-Control"),
        )

    with pytest.raises(ValueError, match="repository"):
        security.upsert_managed_repository(
            conn,
            contract(product_id="DPN-OTHER", full_name="DevelopPioneerNavigate/DPN-Operational-Control"),
        )


def test_required_missing_evidence_is_unknown_and_state_precedence_is_deterministic(conn):
    security = module()
    repo = security.upsert_managed_repository(conn, contract())

    security.record_security_snapshot(
        conn,
        repo["repository_id"],
        {
            "collected_at": "2026-10-02T12:00:00+00:00",
            "commit_sha": "a" * 40,
            "checks": [{"check_id": "ci", "state": "PASS", "detail": "green"}],
        },
    )
    summary = security.repository_security_summary(conn)[0]
    assert summary["overall_state"] == "UNKNOWN"
    assert summary["checks"]["sast"]["state"] == "UNKNOWN"

    security.record_security_snapshot(
        conn,
        repo["repository_id"],
        {
            "collected_at": "2026-10-02T12:05:00+00:00",
            "commit_sha": "b" * 40,
            "checks": [
                {"check_id": "sast", "state": "WARNING", "detail": "review"},
                {"check_id": "secret_scan", "state": "EXCEPTION_ACTIVE", "detail": "temporary exception"},
            ],
        },
    )
    assert security.repository_security_summary(conn)[0]["overall_state"] == "WARNING"

    security.record_security_snapshot(
        conn,
        repo["repository_id"],
        {
            "collected_at": "2026-10-02T12:10:00+00:00",
            "commit_sha": "c" * 40,
            "checks": [{"check_id": "sast", "state": "FAIL", "detail": "blocking finding"}],
        },
    )
    assert security.repository_security_summary(conn)[0]["overall_state"] == "FAIL"


def test_older_snapshot_never_overwrites_newer_check_state(conn):
    security = module()
    repo = security.upsert_managed_repository(conn, contract(gates=["ci"]))

    security.record_security_snapshot(
        conn,
        repo["repository_id"],
        {
            "collected_at": "2026-10-02T13:00:00+00:00",
            "commit_sha": "d" * 40,
            "checks": [{"check_id": "ci", "state": "FAIL", "detail": "newer failure"}],
        },
    )
    security.record_security_snapshot(
        conn,
        repo["repository_id"],
        {
            "collected_at": "2026-10-02T12:00:00+00:00",
            "commit_sha": "e" * 40,
            "checks": [{"check_id": "ci", "state": "PASS", "detail": "stale green"}],
        },
    )

    check = conn.execute(
        "SELECT state,detail,collected_at FROM repository_security_checks WHERE repository_id=? AND check_id='ci'",
        (repo["repository_id"],),
    ).fetchone()
    assert dict(check) == {
        "state": "FAIL",
        "detail": "newer failure",
        "collected_at": "2026-10-02T13:00:00+00:00",
    }


def test_release_evidence_and_deployment_identity_keep_source_links(conn):
    security = module()
    repo = security.upsert_managed_repository(conn, contract())

    release = security.record_release_evidence(
        conn,
        {
            "repository_id": repo["repository_id"],
            "release_id": "v0.14.0",
            "version": "0.14.0",
            "commit_sha": "f" * 40,
            "artifact_digest": "sha256:" + "1" * 64,
            "sbom_digest": "sha256:" + "2" * 64,
            "provenance_ref": "attestation:123",
            "state": "PASS",
            "collected_at": "2026-10-02T14:00:00+00:00",
        },
    )
    deployment = security.record_deployment_identity(
        conn,
        {
            "repository_id": repo["repository_id"],
            "deployment_id": "DPN-OC-PROD",
            "instance_id": "DPN-OC-01",
            "version": "0.14.0",
            "commit_sha": "f" * 40,
            "release_id": release["release_id"],
            "artifact_digest": release["artifact_digest"],
            "runtime_status": "ONLINE",
            "observed_at": "2026-10-02T14:05:00+00:00",
        },
    )

    assert release["commit_sha"] == "f" * 40
    assert deployment["release_id"] == "v0.14.0"
    assert deployment["runtime_status"] == "ONLINE"
    assert conn.execute("SELECT COUNT(*) FROM release_evidence").fetchone()[0] == 1
    assert conn.execute("SELECT COUNT(*) FROM deployment_identities").fetchone()[0] == 1

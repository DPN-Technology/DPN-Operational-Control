from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Any

from app.control_contract import ControlContract

SECURITY_STATES = frozenset({"PASS", "UNKNOWN", "EXCEPTION_ACTIVE", "WARNING", "FAIL"})
STATE_PRECEDENCE = {"PASS": 0, "UNKNOWN": 1, "EXCEPTION_ACTIVE": 2, "WARNING": 3, "FAIL": 4}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_time(value: str) -> datetime:
    parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def initialize_repository_security_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS managed_repositories (
            repository_id TEXT PRIMARY KEY,
            product_id TEXT UNIQUE NOT NULL,
            full_name TEXT UNIQUE NOT NULL,
            name TEXT NOT NULL,
            tier TEXT NOT NULL,
            default_branch TEXT NOT NULL,
            integration_id TEXT,
            runtime_mode TEXT NOT NULL,
            required_gates_json TEXT NOT NULL DEFAULT '[]',
            contract_json TEXT NOT NULL,
            registered_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS repository_security_snapshots (
            snapshot_id TEXT PRIMARY KEY,
            repository_id TEXT NOT NULL,
            commit_sha TEXT NOT NULL DEFAULT '',
            collector_state TEXT NOT NULL DEFAULT 'PASS',
            collected_at TEXT NOT NULL,
            raw_json TEXT NOT NULL DEFAULT '{}',
            FOREIGN KEY(repository_id) REFERENCES managed_repositories(repository_id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS idx_repository_security_snapshots_repo_time
            ON repository_security_snapshots(repository_id,collected_at DESC);
        CREATE TABLE IF NOT EXISTS repository_security_checks (
            repository_id TEXT NOT NULL,
            check_id TEXT NOT NULL,
            state TEXT NOT NULL,
            detail TEXT NOT NULL DEFAULT '',
            source TEXT NOT NULL DEFAULT '',
            evidence_url TEXT NOT NULL DEFAULT '',
            commit_sha TEXT NOT NULL DEFAULT '',
            collected_at TEXT NOT NULL,
            PRIMARY KEY(repository_id,check_id),
            FOREIGN KEY(repository_id) REFERENCES managed_repositories(repository_id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS release_evidence (
            repository_id TEXT NOT NULL,
            release_id TEXT NOT NULL,
            version TEXT NOT NULL,
            commit_sha TEXT NOT NULL,
            artifact_digest TEXT NOT NULL DEFAULT '',
            sbom_digest TEXT NOT NULL DEFAULT '',
            provenance_ref TEXT NOT NULL DEFAULT '',
            state TEXT NOT NULL DEFAULT 'UNKNOWN',
            collected_at TEXT NOT NULL,
            metadata_json TEXT NOT NULL DEFAULT '{}',
            PRIMARY KEY(repository_id,release_id),
            FOREIGN KEY(repository_id) REFERENCES managed_repositories(repository_id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS deployment_identities (
            repository_id TEXT NOT NULL,
            deployment_id TEXT NOT NULL,
            instance_id TEXT NOT NULL DEFAULT '',
            version TEXT NOT NULL DEFAULT '',
            commit_sha TEXT NOT NULL DEFAULT '',
            release_id TEXT NOT NULL DEFAULT '',
            artifact_digest TEXT NOT NULL DEFAULT '',
            runtime_status TEXT NOT NULL DEFAULT 'UNKNOWN',
            observed_at TEXT NOT NULL,
            metadata_json TEXT NOT NULL DEFAULT '{}',
            PRIMARY KEY(repository_id,deployment_id),
            FOREIGN KEY(repository_id) REFERENCES managed_repositories(repository_id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS repository_security_exceptions (
            exception_id TEXT PRIMARY KEY,
            repository_id TEXT NOT NULL,
            check_id TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'ACTIVE',
            justification TEXT NOT NULL,
            risk TEXT NOT NULL,
            mitigation TEXT NOT NULL,
            owner TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY(repository_id) REFERENCES managed_repositories(repository_id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS idx_repository_security_exceptions_repo
            ON repository_security_exceptions(repository_id,status,expires_at);
        """
    )
    conn.commit()


def _require_repository(conn: sqlite3.Connection, repository_id: str) -> None:
    if not conn.execute("SELECT 1 FROM managed_repositories WHERE repository_id=?", (repository_id,)).fetchone():
        raise ValueError(f"unknown managed repository: {repository_id}")


def upsert_managed_repository(conn: sqlite3.Connection, contract: ControlContract) -> dict[str, Any]:
    repository_id = contract.product_id
    by_product = conn.execute(
        "SELECT * FROM managed_repositories WHERE product_id=?", (contract.product_id,)
    ).fetchone()
    if by_product and by_product["full_name"] != contract.repository.full_name:
        raise ValueError(
            f"product_id {contract.product_id} is already bound to repository {by_product['full_name']}"
        )
    by_repo = conn.execute(
        "SELECT * FROM managed_repositories WHERE full_name=?", (contract.repository.full_name,)
    ).fetchone()
    if by_repo and by_repo["product_id"] != contract.product_id:
        raise ValueError(
            f"repository {contract.repository.full_name} is already bound to product_id {by_repo['product_id']}"
        )

    now = _now()
    contract_json = json.dumps(contract.model_dump(mode="json"), separators=(",", ":"), sort_keys=True)
    gates_json = json.dumps(contract.security.required_gates, separators=(",", ":"))
    if by_product:
        conn.execute(
            """
            UPDATE managed_repositories
            SET name=?,tier=?,default_branch=?,integration_id=?,runtime_mode=?,required_gates_json=?,contract_json=?,updated_at=?
            WHERE repository_id=?
            """,
            (
                contract.name,
                contract.security.tier,
                contract.repository.default_branch,
                contract.runtime.integration_id,
                contract.runtime.mode,
                gates_json,
                contract_json,
                now,
                repository_id,
            ),
        )
    else:
        conn.execute(
            """
            INSERT INTO managed_repositories(
                repository_id,product_id,full_name,name,tier,default_branch,integration_id,runtime_mode,
                required_gates_json,contract_json,registered_at,updated_at
            ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                repository_id,
                contract.product_id,
                contract.repository.full_name,
                contract.name,
                contract.security.tier,
                contract.repository.default_branch,
                contract.runtime.integration_id,
                contract.runtime.mode,
                gates_json,
                contract_json,
                now,
                now,
            ),
        )
    conn.commit()
    return dict(conn.execute("SELECT * FROM managed_repositories WHERE repository_id=?", (repository_id,)).fetchone())


def record_security_snapshot(conn: sqlite3.Connection, repository_id: str, snapshot: dict[str, Any]) -> dict[str, Any]:
    _require_repository(conn, repository_id)
    collected_at = str(snapshot["collected_at"])
    _parse_time(collected_at)
    collector_state = str(snapshot.get("collector_state", "PASS")).upper()
    if collector_state not in SECURITY_STATES:
        raise ValueError(f"invalid collector state: {collector_state}")
    commit_sha = str(snapshot.get("commit_sha") or "")
    checks = list(snapshot.get("checks") or [])
    snapshot_id = str(snapshot.get("snapshot_id") or f"RSS-{uuid.uuid4().hex[:16].upper()}")
    conn.execute(
        "INSERT INTO repository_security_snapshots(snapshot_id,repository_id,commit_sha,collector_state,collected_at,raw_json) VALUES(?,?,?,?,?,?)",
        (snapshot_id, repository_id, commit_sha, collector_state, collected_at, json.dumps(snapshot, separators=(",", ":"), sort_keys=True)),
    )
    updated = 0
    stale = 0
    for check in checks:
        check_id = str(check.get("check_id") or "").strip()
        if not check_id:
            raise ValueError("security check requires check_id")
        state = str(check.get("state") or "UNKNOWN").upper()
        if state not in SECURITY_STATES:
            raise ValueError(f"invalid security state for {check_id}: {state}")
        existing = conn.execute(
            "SELECT collected_at FROM repository_security_checks WHERE repository_id=? AND check_id=?",
            (repository_id, check_id),
        ).fetchone()
        if existing and _parse_time(existing["collected_at"]) > _parse_time(collected_at):
            stale += 1
            continue
        conn.execute(
            """
            INSERT INTO repository_security_checks(repository_id,check_id,state,detail,source,evidence_url,commit_sha,collected_at)
            VALUES(?,?,?,?,?,?,?,?)
            ON CONFLICT(repository_id,check_id) DO UPDATE SET
                state=excluded.state,detail=excluded.detail,source=excluded.source,evidence_url=excluded.evidence_url,
                commit_sha=excluded.commit_sha,collected_at=excluded.collected_at
            """,
            (
                repository_id,
                check_id,
                state,
                str(check.get("detail") or ""),
                str(check.get("source") or ""),
                str(check.get("evidence_url") or ""),
                str(check.get("commit_sha") or commit_sha),
                collected_at,
            ),
        )
        updated += 1
    conn.commit()
    return {"snapshot_id": snapshot_id, "updated_checks": updated, "stale_checks": stale}


def repository_security_summary(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    summaries: list[dict[str, Any]] = []
    for repo_row in conn.execute("SELECT * FROM managed_repositories ORDER BY product_id"):
        repo = dict(repo_row)
        required = list(json.loads(repo.get("required_gates_json") or "[]"))
        current = {
            row["check_id"]: dict(row)
            for row in conn.execute(
                "SELECT * FROM repository_security_checks WHERE repository_id=? ORDER BY check_id",
                (repo["repository_id"],),
            )
        }
        checks: dict[str, dict[str, Any]] = {}
        for check_id in sorted(set(required) | set(current)):
            if check_id in current:
                checks[check_id] = current[check_id]
            else:
                checks[check_id] = {
                    "repository_id": repo["repository_id"],
                    "check_id": check_id,
                    "state": "UNKNOWN",
                    "detail": "No current evidence",
                    "source": "",
                    "evidence_url": "",
                    "commit_sha": "",
                    "collected_at": "",
                }
        states = [checks[check_id]["state"] for check_id in required] if required else ["UNKNOWN"]
        overall = max(states, key=lambda state: STATE_PRECEDENCE.get(state, STATE_PRECEDENCE["UNKNOWN"]))
        summaries.append(
            {
                "repository_id": repo["repository_id"],
                "product_id": repo["product_id"],
                "full_name": repo["full_name"],
                "name": repo["name"],
                "tier": repo["tier"],
                "runtime_mode": repo["runtime_mode"],
                "overall_state": overall,
                "checks": checks,
            }
        )
    return summaries


def record_release_evidence(conn: sqlite3.Connection, evidence: dict[str, Any]) -> dict[str, Any]:
    repository_id = str(evidence["repository_id"])
    _require_repository(conn, repository_id)
    state = str(evidence.get("state") or "UNKNOWN").upper()
    if state not in SECURITY_STATES:
        raise ValueError(f"invalid release evidence state: {state}")
    collected_at = str(evidence["collected_at"])
    _parse_time(collected_at)
    release_id = str(evidence["release_id"])
    existing = conn.execute(
        "SELECT * FROM release_evidence WHERE repository_id=? AND release_id=?", (repository_id, release_id)
    ).fetchone()
    if existing and _parse_time(existing["collected_at"]) > _parse_time(collected_at):
        return dict(existing)
    conn.execute(
        """
        INSERT INTO release_evidence(repository_id,release_id,version,commit_sha,artifact_digest,sbom_digest,provenance_ref,state,collected_at,metadata_json)
        VALUES(?,?,?,?,?,?,?,?,?,?)
        ON CONFLICT(repository_id,release_id) DO UPDATE SET
            version=excluded.version,commit_sha=excluded.commit_sha,artifact_digest=excluded.artifact_digest,
            sbom_digest=excluded.sbom_digest,provenance_ref=excluded.provenance_ref,state=excluded.state,
            collected_at=excluded.collected_at,metadata_json=excluded.metadata_json
        """,
        (
            repository_id,
            release_id,
            str(evidence.get("version") or ""),
            str(evidence.get("commit_sha") or ""),
            str(evidence.get("artifact_digest") or ""),
            str(evidence.get("sbom_digest") or ""),
            str(evidence.get("provenance_ref") or ""),
            state,
            collected_at,
            json.dumps(evidence.get("metadata") or {}, separators=(",", ":"), sort_keys=True),
        ),
    )
    conn.commit()
    return dict(conn.execute("SELECT * FROM release_evidence WHERE repository_id=? AND release_id=?", (repository_id, release_id)).fetchone())


def record_deployment_identity(conn: sqlite3.Connection, identity: dict[str, Any]) -> dict[str, Any]:
    repository_id = str(identity["repository_id"])
    _require_repository(conn, repository_id)
    deployment_id = str(identity["deployment_id"])
    observed_at = str(identity["observed_at"])
    _parse_time(observed_at)
    existing = conn.execute(
        "SELECT * FROM deployment_identities WHERE repository_id=? AND deployment_id=?", (repository_id, deployment_id)
    ).fetchone()
    if existing and _parse_time(existing["observed_at"]) > _parse_time(observed_at):
        return dict(existing)
    conn.execute(
        """
        INSERT INTO deployment_identities(repository_id,deployment_id,instance_id,version,commit_sha,release_id,artifact_digest,runtime_status,observed_at,metadata_json)
        VALUES(?,?,?,?,?,?,?,?,?,?)
        ON CONFLICT(repository_id,deployment_id) DO UPDATE SET
            instance_id=excluded.instance_id,version=excluded.version,commit_sha=excluded.commit_sha,
            release_id=excluded.release_id,artifact_digest=excluded.artifact_digest,runtime_status=excluded.runtime_status,
            observed_at=excluded.observed_at,metadata_json=excluded.metadata_json
        """,
        (
            repository_id,
            deployment_id,
            str(identity.get("instance_id") or ""),
            str(identity.get("version") or ""),
            str(identity.get("commit_sha") or ""),
            str(identity.get("release_id") or ""),
            str(identity.get("artifact_digest") or ""),
            str(identity.get("runtime_status") or "UNKNOWN").upper(),
            observed_at,
            json.dumps(identity.get("metadata") or {}, separators=(",", ":"), sort_keys=True),
        ),
    )
    conn.commit()
    return dict(conn.execute("SELECT * FROM deployment_identities WHERE repository_id=? AND deployment_id=?", (repository_id, deployment_id)).fetchone())

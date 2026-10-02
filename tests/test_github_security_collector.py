import io
import json
import socket
import sqlite3
from urllib.error import HTTPError

from app.control_contract import ControlContract
from app.repository_security import initialize_repository_security_schema, upsert_managed_repository


class FakeHeaders(dict):
    def get(self, key, default=None):
        return super().get(key, default)


class FakeResponse:
    def __init__(self, payload, status=200, headers=None):
        self.payload = payload
        self.status = status
        self.headers = FakeHeaders(headers or {})

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self):
        return json.dumps(self.payload).encode()


class FakeOpener:
    def __init__(self, routes):
        self.routes = routes
        self.requests = []

    def __call__(self, request, timeout=10):
        self.requests.append(request)
        path = request.full_url.split("api.github.com", 1)[-1]
        value = self.routes[path]
        if isinstance(value, Exception):
            raise value
        return FakeResponse(value)


def repo_contract(gates=None):
    return ControlContract.model_validate(
        {
            "schema_version": "1.0",
            "product_id": "DPN-OPERATIONAL-CONTROL",
            "name": "DPN Operational Control",
            "repository": {"full_name": "DevelopPioneerNavigate/DPN-Operational-Control", "default_branch": "main"},
            "security": {"tier": "A", "required_gates": gates or ["ci", "sast", "secret_scan", "dependencies", "workflow_security", "release_integrity", "sbom", "licenses"]},
            "runtime": {"mode": "persistent-service", "integration_id": "DPN-OC", "version_source": "app.main.VERSION", "capabilities": ["health_check"], "telemetry": ["health"]},
            "release": {"artifact_types": ["source"], "requires_sbom": True, "requires_provenance": True},
            "ownership": {"owner": "DPN Technology", "third_party_licenses": "THIRD_PARTY_LICENSES.md"},
        }
    )


def managed_repo():
    return {
        "repository_id": "DPN-OPERATIONAL-CONTROL",
        "full_name": "DevelopPioneerNavigate/DPN-Operational-Control",
        "default_branch": "main",
        "required_gates_json": json.dumps(["ci", "sast", "secret_scan", "dependencies", "workflow_security", "release_integrity", "sbom", "licenses"]),
    }


def successful_routes():
    base = "/repos/DevelopPioneerNavigate/DPN-Operational-Control"
    sha = "a" * 40
    return {
        base: {"default_branch": "main", "html_url": "https://github.com/DevelopPioneerNavigate/DPN-Operational-Control"},
        base + "/commits/main": {"sha": sha, "html_url": "https://github.com/commit/" + sha},
        base + "/actions/runs?branch=main&per_page=100": {
            "workflow_runs": [
                {"name": "CI", "status": "completed", "conclusion": "success", "head_sha": sha, "html_url": "https://github.com/run/ci"},
                {"name": "Security Gates", "status": "completed", "conclusion": "success", "head_sha": sha, "html_url": "https://github.com/run/security"},
                {"name": "CodeQL", "status": "completed", "conclusion": "success", "head_sha": sha, "html_url": "https://github.com/run/codeql"},
                {"name": "Supply Chain", "status": "completed", "conclusion": "success", "head_sha": sha, "html_url": "https://github.com/run/supply"},
                {"name": "Release", "status": "completed", "conclusion": "success", "head_sha": sha, "html_url": "https://github.com/run/release"},
            ]
        },
        base + "/code-scanning/alerts?state=open&per_page=100": [],
        base + "/secret-scanning/alerts?state=open&per_page=100": [],
        base + "/dependabot/alerts?state=open&per_page=100": [],
        base + "/releases/latest": {
            "tag_name": "v0.14.0",
            "target_commitish": "main",
            "published_at": "2026-10-02T12:00:00Z",
            "html_url": "https://github.com/release/v0.14.0",
        },
    }


def http_error(code, headers=None):
    return HTTPError(
        "https://api.github.com/test",
        code,
        "failure",
        headers or {},
        io.BytesIO(b'{"message":"denied"}'),
    )


def test_successful_collection_normalizes_security_and_release_evidence():
    from app.github_security_collector import GitHubSecurityCollector

    opener = FakeOpener(successful_routes())
    collector = GitHubSecurityCollector(token="read-only-token", opener=opener, clock=lambda: "2026-10-02T15:00:00+00:00")

    snapshot = collector.collect(managed_repo())

    assert snapshot["collector_state"] == "PASS"
    assert snapshot["commit_sha"] == "a" * 40
    checks = {item["check_id"]: item for item in snapshot["checks"]}
    assert set(checks) == {"ci", "sast", "secret_scan", "dependencies", "workflow_security", "release_integrity", "sbom", "licenses"}
    assert all(item["state"] == "PASS" for item in checks.values())
    assert snapshot["release"]["release_id"] == "v0.14.0"
    assert snapshot["release"]["commit_sha"] == "a" * 40
    assert all(request.get_method() == "GET" for request in opener.requests)


def test_authentication_failure_returns_unknown_without_exposing_token():
    from app.github_security_collector import GitHubSecurityCollector

    base = "/repos/DevelopPioneerNavigate/DPN-Operational-Control"
    collector = GitHubSecurityCollector(
        token="super-secret-read-token",
        opener=FakeOpener({base: http_error(401)}),
        clock=lambda: "2026-10-02T15:00:00+00:00",
    )

    snapshot = collector.collect(managed_repo())

    assert snapshot["collector_state"] == "UNKNOWN"
    assert all(item["state"] == "UNKNOWN" for item in snapshot["checks"])
    assert "super-secret-read-token" not in json.dumps(snapshot)


def test_rate_limit_and_network_timeout_are_unknown_not_pass():
    from app.github_security_collector import GitHubSecurityCollector

    base = "/repos/DevelopPioneerNavigate/DPN-Operational-Control"
    for failure in (
        http_error(403, {"X-RateLimit-Remaining": "0"}),
        socket.timeout("network timeout"),
    ):
        snapshot = GitHubSecurityCollector(
            token="read-token",
            opener=FakeOpener({base: failure}),
            clock=lambda: "2026-10-02T15:00:00+00:00",
        ).collect(managed_repo())

        assert snapshot["collector_state"] == "UNKNOWN"
        assert all(item["state"] == "UNKNOWN" for item in snapshot["checks"])
        assert "rate" in snapshot["collector_detail"].lower() or "network" in snapshot["collector_detail"].lower()


def test_missing_workflow_evidence_remains_unknown():
    from app.github_security_collector import GitHubSecurityCollector

    routes = successful_routes()
    base = "/repos/DevelopPioneerNavigate/DPN-Operational-Control"
    routes[base + "/actions/runs?branch=main&per_page=100"] = {"workflow_runs": []}
    routes[base + "/code-scanning/alerts?state=open&per_page=100"] = http_error(403)
    routes[base + "/secret-scanning/alerts?state=open&per_page=100"] = http_error(403)
    routes[base + "/dependabot/alerts?state=open&per_page=100"] = http_error(403)

    snapshot = GitHubSecurityCollector(
        token="read-token",
        opener=FakeOpener(routes),
        clock=lambda: "2026-10-02T15:00:00+00:00",
    ).collect(managed_repo())
    checks = {item["check_id"]: item for item in snapshot["checks"]}

    assert checks["ci"]["state"] == "UNKNOWN"
    assert checks["sast"]["state"] == "UNKNOWN"
    assert checks["secret_scan"]["state"] == "UNKNOWN"
    assert checks["dependencies"]["state"] == "UNKNOWN"
    assert checks["workflow_security"]["state"] == "UNKNOWN"


def test_collect_all_preserves_newer_evidence_when_collector_returns_stale_snapshot():
    from app.github_security_collector import collect_all_managed_repositories
    from app.repository_security import record_security_snapshot

    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    initialize_repository_security_schema(conn)
    repo = upsert_managed_repository(conn, repo_contract(gates=["ci"]))
    record_security_snapshot(
        conn,
        repo["repository_id"],
        {
            "collected_at": "2026-10-02T16:00:00+00:00",
            "commit_sha": "f" * 40,
            "checks": [{"check_id": "ci", "state": "FAIL", "detail": "newer failure"}],
        },
    )

    class StaleCollector:
        def collect(self, repository):
            return {
                "collected_at": "2026-10-02T15:00:00+00:00",
                "commit_sha": "e" * 40,
                "collector_state": "PASS",
                "collector_detail": "",
                "checks": [{"check_id": "ci", "state": "PASS", "detail": "stale green"}],
            }

    report = collect_all_managed_repositories(conn, collector=StaleCollector())
    current = conn.execute(
        "SELECT state,detail,collected_at FROM repository_security_checks WHERE repository_id=? AND check_id='ci'",
        (repo["repository_id"],),
    ).fetchone()

    assert report["repositories"] == 1
    assert dict(current) == {"state": "FAIL", "detail": "newer failure", "collected_at": "2026-10-02T16:00:00+00:00"}

from __future__ import annotations

import json
import os
import socket
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Any, Callable, Mapping

from app.repository_security import record_release_evidence, record_security_snapshot


class GitHubCollectorError(RuntimeError):
    def __init__(self, detail: str, *, status: int | None = None):
        super().__init__(detail)
        self.detail = detail
        self.status = status


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def _required_gates(repository: Mapping[str, Any]) -> list[str]:
    value = repository.get("required_gates_json", "[]")
    if isinstance(value, str):
        try:
            parsed = json.loads(value or "[]")
        except json.JSONDecodeError:
            return []
        return [str(item) for item in parsed]
    return [str(item) for item in (value or [])]


def _run_state(run: Mapping[str, Any] | None) -> str:
    if not run:
        return "UNKNOWN"
    status = str(run.get("status") or "").lower()
    conclusion = str(run.get("conclusion") or "").lower()
    if status != "completed":
        return "WARNING"
    if conclusion == "success":
        return "PASS"
    if conclusion in {"failure", "timed_out", "startup_failure"}:
        return "FAIL"
    if conclusion in {"cancelled", "neutral", "skipped", "action_required"}:
        return "WARNING"
    return "UNKNOWN"


class GitHubSecurityCollector:
    def __init__(
        self,
        token: str | None = None,
        *,
        opener: Callable[..., Any] | None = None,
        clock: Callable[[], str] | None = None,
        base_url: str = "https://api.github.com",
        timeout: int = 10,
    ):
        self.token = token if token is not None else os.getenv("DPN_GITHUB_READ_TOKEN", "")
        self.opener = opener or urllib.request.urlopen
        self.clock = clock or _utcnow
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def _request_json(self, path: str) -> Any:
        headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": "DPN-Operational-Control/RepositorySecurityCollector",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        request = urllib.request.Request(self.base_url + path, headers=headers, method="GET")
        try:
            with self.opener(request, timeout=self.timeout) as response:
                return json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            remaining = str(getattr(exc, "headers", {}).get("X-RateLimit-Remaining", ""))
            if exc.code == 403 and remaining == "0":
                raise GitHubCollectorError("GitHub API rate limit reached", status=403) from None
            if exc.code == 401:
                raise GitHubCollectorError("GitHub API authentication failed (401)", status=401) from None
            if exc.code == 403:
                raise GitHubCollectorError("GitHub API access denied (403)", status=403) from None
            if exc.code == 404:
                raise GitHubCollectorError("GitHub API evidence endpoint is not available (404)", status=404) from None
            raise GitHubCollectorError(f"GitHub API request failed ({exc.code})", status=exc.code) from None
        except (urllib.error.URLError, socket.timeout, TimeoutError, OSError):
            raise GitHubCollectorError("GitHub API network request failed") from None
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise GitHubCollectorError("GitHub API returned invalid JSON") from None

    def _unknown_snapshot(self, repository: Mapping[str, Any], detail: str) -> dict[str, Any]:
        return {
            "collected_at": self.clock(),
            "commit_sha": "",
            "collector_state": "UNKNOWN",
            "collector_detail": detail,
            "checks": [
                {"check_id": gate, "state": "UNKNOWN", "detail": detail, "source": "github"}
                for gate in _required_gates(repository)
            ],
        }

    def _optional(self, path: str) -> tuple[Any | None, str | None]:
        try:
            return self._request_json(path), None
        except GitHubCollectorError as exc:
            return None, exc.detail

    @staticmethod
    def _workflow_run(
        runs: list[dict[str, Any]],
        sha: str,
        predicates: tuple[str, ...],
        *,
        exact_ci: bool = False,
    ) -> dict[str, Any] | None:
        for run in runs:
            if str(run.get("head_sha") or "") != sha:
                continue
            name = str(run.get("name") or "").lower()
            if exact_ci and name == "ci":
                return run
            if not exact_ci and any(token in name for token in predicates):
                return run
        return None

    @staticmethod
    def _workflow_check(
        check_id: str,
        run: Mapping[str, Any] | None,
        missing_detail: str,
    ) -> dict[str, Any]:
        return {
            "check_id": check_id,
            "state": _run_state(run),
            "detail": f"Workflow {run.get('name')} concluded {run.get('conclusion')}" if run else missing_detail,
            "source": "github-actions",
            "evidence_url": str(run.get("html_url") or "") if run else "",
        }

    @staticmethod
    def _alert_check(
        check_id: str,
        alerts: Any | None,
        error: str | None,
        fallback: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        if alerts is not None:
            count = len(alerts) if isinstance(alerts, list) else 0
            return {
                "check_id": check_id,
                "state": "PASS" if count == 0 else "FAIL",
                "detail": "No open GitHub alerts" if count == 0 else f"{count} open GitHub alert(s)",
                "source": "github-security",
            }
        if fallback:
            return GitHubSecurityCollector._workflow_check(check_id, fallback, error or "No security evidence")
        return {
            "check_id": check_id,
            "state": "UNKNOWN",
            "detail": error or "No security evidence",
            "source": "github-security",
        }

    def collect(self, repository: Mapping[str, Any]) -> dict[str, Any]:
        required = _required_gates(repository)
        if not self.token:
            return self._unknown_snapshot(repository, "DPN_GITHUB_READ_TOKEN is not configured")

        full_name = str(repository["full_name"])
        repo_path = "/repos/" + "/".join(urllib.parse.quote(part, safe="") for part in full_name.split("/", 1))
        try:
            metadata = self._request_json(repo_path)
            default_branch = str(metadata.get("default_branch") or repository.get("default_branch") or "main")
            commit = self._request_json(f"{repo_path}/commits/{urllib.parse.quote(default_branch, safe='')}")
        except GitHubCollectorError as exc:
            return self._unknown_snapshot(repository, exc.detail)

        commit_sha = str(commit.get("sha") or "")
        runs_payload, runs_error = self._optional(
            f"{repo_path}/actions/runs?branch={urllib.parse.quote(default_branch, safe='')}&per_page=100"
        )
        runs = list((runs_payload or {}).get("workflow_runs") or []) if isinstance(runs_payload, dict) else []
        code_alerts, code_error = self._optional(f"{repo_path}/code-scanning/alerts?state=open&per_page=100")
        secret_alerts, secret_error = self._optional(f"{repo_path}/secret-scanning/alerts?state=open&per_page=100")
        dependency_alerts, dependency_error = self._optional(f"{repo_path}/dependabot/alerts?state=open&per_page=100")
        release, release_error = self._optional(f"{repo_path}/releases/latest")

        ci_run = self._workflow_run(runs, commit_sha, (), exact_ci=True) or self._workflow_run(
            runs, commit_sha, ("quality", "validation")
        )
        security_run = self._workflow_run(runs, commit_sha, ("security",))
        codeql_run = self._workflow_run(runs, commit_sha, ("codeql", "sast"))
        dependency_run = self._workflow_run(runs, commit_sha, ("dependency", "audit"))
        supply_run = self._workflow_run(runs, commit_sha, ("supply chain", "sbom", "license"))
        release_run = self._workflow_run(runs, commit_sha, ("release",))

        checks_by_id: dict[str, dict[str, Any]] = {
            "ci": self._workflow_check(
                "ci", ci_run, runs_error or "No CI workflow evidence for current default-branch commit"
            ),
            "sast": self._alert_check("sast", code_alerts, code_error, codeql_run),
            "secret_scan": self._alert_check(
                "secret_scan",
                secret_alerts,
                secret_error,
                self._workflow_run(runs, commit_sha, ("secret",)),
            ),
            "dependencies": self._alert_check("dependencies", dependency_alerts, dependency_error, dependency_run),
            "workflow_security": self._workflow_check(
                "workflow_security",
                security_run,
                runs_error or "No workflow-security evidence for current default-branch commit",
            ),
            "release_integrity": self._workflow_check(
                "release_integrity",
                release_run,
                runs_error or "No release workflow evidence for current default-branch commit",
            ),
            "sbom": self._workflow_check(
                "sbom",
                supply_run,
                runs_error or "No SBOM/supply-chain workflow evidence for current default-branch commit",
            ),
            "licenses": self._workflow_check(
                "licenses",
                supply_run,
                runs_error or "No license/supply-chain workflow evidence for current default-branch commit",
            ),
        }
        checks = []
        for gate in required:
            item = dict(
                checks_by_id.get(gate)
                or {
                    "check_id": gate,
                    "state": "UNKNOWN",
                    "detail": "No collector mapping for required gate",
                    "source": "github",
                }
            )
            item["commit_sha"] = commit_sha
            checks.append(item)

        snapshot: dict[str, Any] = {
            "collected_at": self.clock(),
            "commit_sha": commit_sha,
            "collector_state": "PASS",
            "collector_detail": "",
            "checks": checks,
        }
        if isinstance(release, dict) and release.get("tag_name"):
            target = str(release.get("target_commitish") or "")
            release_commit = commit_sha if target == default_branch or not target else target
            snapshot["release"] = {
                "release_id": str(release["tag_name"]),
                "version": str(release["tag_name"]).lstrip("v"),
                "commit_sha": release_commit,
                "artifact_digest": "",
                "sbom_digest": "",
                "provenance_ref": str(release.get("html_url") or ""),
                "state": checks_by_id["release_integrity"]["state"],
                "collected_at": snapshot["collected_at"],
                "metadata": {"published_at": release.get("published_at") or ""},
            }
        elif release_error:
            snapshot["release_detail"] = release_error
        return snapshot


def collect_all_managed_repositories(conn, collector: Any | None = None) -> dict[str, Any]:
    collector = collector or GitHubSecurityCollector()
    repositories = [dict(row) for row in conn.execute("SELECT * FROM managed_repositories ORDER BY product_id")]
    results: list[dict[str, Any]] = []
    for repository in repositories:
        snapshot = collector.collect(repository)
        stored = record_security_snapshot(conn, repository["repository_id"], snapshot)
        release = snapshot.get("release")
        if isinstance(release, dict):
            record_release_evidence(conn, {"repository_id": repository["repository_id"], **release})
        results.append(
            {
                "repository_id": repository["repository_id"],
                "collector_state": snapshot.get("collector_state", "UNKNOWN"),
                **stored,
            }
        )
    return {"repositories": len(repositories), "results": results}

# Operational Control Repository Security Plane Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Extend DPN Operational Control into the authoritative repository-security, release-trust, and source-to-runtime control plane for the DPN ecosystem.

**Architecture:** Add isolated control-contract, repository-security, GitHub collection, and release-traceability modules around the existing FastAPI control plane. Reuse the existing Integration Fabric, NEXUS topology, alert/War Room model, identity boundaries, and Python/TypeScript SDKs. Runtime identities, GitHub read credentials, GitHub write credentials, and signing credentials remain separate.

**Tech Stack:** Python 3.11/3.13, FastAPI, Pydantic, SQLite, standard-library HTTP/HMAC, Node.js 22 UI behavior tests, existing DPN Integration Fabric.

**Spec:** `docs/superpowers/specs/2026-10-02-dpn-repository-security-platform-design.md`

## Global Constraints

- DPN Operational Control is the ecosystem control plane; do not create a parallel repository-management service.
- Every managed product uses a machine-readable `.dpn/operational-control.json` contract with no credentials in source.
- Runtime health and release trust are distinct states.
- Preserve the existing signed Integration Fabric, replay protection, destination binding, Unified DPN Identity, approval gates, and NEXUS behavior.
- GitHub monitoring defaults to read-only credentials; write/release credentials are separate.
- Arbitrary remote shell execution is not a standard control-plane capability.
- Third-party Actions must be pinned to full immutable commit SHAs.
- Checkout must use `persist-credentials: false` unless a narrowly documented write job requires otherwise.
- Existing mature security/release controls must not be weakened.

## Review Focus

1. **Malicious/invalid repository contract:** reject path traversal, credentials, unknown enum values, duplicate product IDs, and missing required identifiers instead of partially registering it.
2. **Stale or conflicting GitHub evidence:** newer security snapshots must win deterministically; an older collector run must never overwrite newer release/security state.
3. **Healthy runtime with untrusted release:** display ONLINE runtime health and FAIL/UNKNOWN release trust independently; never collapse them into one green state.
4. **Collector credential failure/rate limit:** keep last-known evidence with explicit stale/UNKNOWN state and never silently mark checks PASS.
5. **Critical Tier A security regression:** create/update one deduplicated Operational Control alert without alert storms and without automatically executing privileged remediation.

---

### Task 1: Define and validate the DPN Control Contract

**Files:**
- Create: `app/control_contract.py`
- Create: `schemas/dpn-operational-control.schema.json`
- Create: `.dpn/operational-control.json`
- Create: `tests/test_control_contract.py`
- Create: `tools/validate_control_contract.py`
- Modify: `docs/ARCHITECTURE.md`

**Interfaces:**
- Produces: `ControlContract`, `ControlContractRepository`, `ControlContractRuntime`, `ControlContractSecurity`, `load_control_contract(path: Path) -> ControlContract`, `validate_control_contract_document(document: dict[str, Any]) -> list[str]`.
- Consumes: no new application interfaces.

- [ ] **Step 1: Write contract validation tests**

Add tests proving a valid Operational Control manifest loads and that manifests containing a `secret`, `token`, `password`, private-key marker, invalid tier, duplicate command, or `../` path fail validation.

- [ ] **Step 2: Run the contract tests and verify they fail**

Run: `python -m pytest -q tests/test_control_contract.py`  
Expected: FAIL because `app.control_contract` does not exist.

- [ ] **Step 3: Implement the Pydantic contract models and validation**

Required top-level fields: `schema_version`, `product_id`, `name`, `repository`, `security`, `runtime`, `release`, `ownership`.  
Required `schema_version`: `"1.0"`.  
Required tiers: `A | B | C`.  
Supported runtime command declarations are strings from the explicit capability allowlist; the contract grants no permission by itself.

- [ ] **Step 4: Add JSON Schema and CLI validation**

`tools/validate_control_contract.py [path]` exits 0 only for a valid contract and emits actionable validation errors.

- [ ] **Step 5: Add Operational Control's own manifest**

Use product ID `DPN-OPERATIONAL-CONTROL`, tier `A`, repository `DevelopPioneerNavigate/DPN-Operational-Control`, Integration Fabric identity `DPN-OC`, and current version source `app.main.VERSION`.

- [ ] **Step 6: Verify**

Run:
`python tools/validate_control_contract.py .dpn/operational-control.json`
`python -m pytest -q tests/test_control_contract.py`

Expected: PASS.

- [ ] **Step 7: Commit**

Commit message: `feat: define DPN operational control contract`.

### Task 2: Add repository-security and release-trust persistence

**Files:**
- Create: `app/repository_security.py`
- Create: `tests/test_repository_security.py`
- Modify: `app/main.py`

**Interfaces:**
- Consumes: `ControlContract` from Task 1 and existing `db()`, `utcnow()`, alert/project tables.
- Produces: `upsert_managed_repository(conn, contract)`, `record_security_snapshot(conn, repository_id, snapshot)`, `repository_security_summary(conn)`, `record_release_evidence(conn, evidence)`, `record_deployment_identity(conn, identity)`.

- [ ] **Step 1: Write failing database behavior tests**

Cover idempotent repo registration, unique `product_id`/repository identity, PASS/WARNING/FAIL/UNKNOWN/EXCEPTION_ACTIVE states, monotonic snapshot timestamps, release-to-commit linkage, and deployment-to-release linkage.

- [ ] **Step 2: Run tests to verify failure**

Run: `python -m pytest -q tests/test_repository_security.py`  
Expected: FAIL because repository-security persistence is absent.

- [ ] **Step 3: Implement isolated schema initialization**

Create tables for managed repositories, security snapshots/checks, release evidence, deployment identities, and security exceptions. Add foreign keys and unique constraints. Integrate initialization from existing `init_db()` without moving unrelated existing schema code.

- [ ] **Step 4: Implement state aggregation**

Repository status precedence: `FAIL > WARNING > EXCEPTION_ACTIVE > UNKNOWN > PASS` for blocking posture, while retaining individual check states. Missing required evidence is `UNKNOWN`, never PASS.

- [ ] **Step 5: Test stale-evidence rejection**

A snapshot with `collected_at` older than the currently stored snapshot for the same repository/check must not overwrite it.

- [ ] **Step 6: Verify**

Run: `python -m pytest -q tests/test_repository_security.py tests/test_program_health.py tests/test_automation_integration.py`  
Expected: PASS.

- [ ] **Step 7: Commit**

Commit message: `feat: persist repository security and release trust`.

### Task 3: Build the read-only GitHub security collector

**Files:**
- Create: `app/github_security_collector.py`
- Create: `tests/test_github_security_collector.py`
- Modify: `app/main.py`
- Modify: `requirements-dev.txt` only if test tooling requires it; do not add runtime HTTP dependencies.

**Interfaces:**
- Consumes: repository registrations from Task 2 and environment variable `DPN_GITHUB_READ_TOKEN`.
- Produces: `GitHubSecurityCollector.collect(repository: ManagedRepository) -> RepositorySecuritySnapshot` and `collect_all_managed_repositories(conn) -> CollectionReport`.

- [ ] **Step 1: Write mocked collector tests**

Cover successful collection, 401/403, rate-limit response, network timeout, missing workflow evidence, stale evidence, default-branch SHA, workflow/check state normalization, and no token logging.

- [ ] **Step 2: Verify tests fail**

Run: `python -m pytest -q tests/test_github_security_collector.py`.

- [ ] **Step 3: Implement standard-library GitHub REST reads**

Read only the endpoints necessary for repository metadata, default-branch commit, workflow/check conclusions, releases, and security evidence that the token/account can access. Never request repository write scope.

- [ ] **Step 4: Normalize evidence**

Map provider results into stable DPN check IDs such as `ci`, `sast`, `secret_scan`, `dependencies`, `workflow_security`, `release_integrity`, `sbom`, `licenses`.

- [ ] **Step 5: Implement stale/unknown behavior**

Collector failures preserve last-known data but mark collector freshness separately. Do not turn an API failure into PASS or erase the last verified release.

- [ ] **Step 6: Verify**

Run: `python -m pytest -q tests/test_github_security_collector.py tests/test_repository_security.py`.

- [ ] **Step 7: Commit**

Commit message: `feat: collect GitHub repository security evidence`.

### Task 4: Expose repository-security APIs behind existing identity controls

**Files:**
- Modify: `app/main.py`
- Create: `tests/test_repository_security_api.py`

**Interfaces:**
- Consumes: Task 2 persistence and Task 3 collector.
- Produces:
  - `GET /api/v1/repositories/security`
  - `GET /api/v1/repositories/security/{product_id}`
  - `POST /api/v1/repositories/security/refresh` (authorized operator)
  - `GET /api/v1/releases/trust/{product_id}`

- [ ] **Step 1: Write authorization/API tests**

Unauthenticated reads return 401. Normal authenticated operators may read posture. Refresh requires the existing security/admin permission level chosen for security-sensitive operations. API responses distinguish runtime status from release/security trust.

- [ ] **Step 2: Run tests to verify failure**

Run: `python -m pytest -q tests/test_repository_security_api.py`.

- [ ] **Step 3: Implement endpoints using existing request identity helpers**

Do not create a new auth mechanism. Refresh is server-side and uses only the configured read token.

- [ ] **Step 4: Add API response tests for UNKNOWN evidence**

A repo with no collector evidence returns `UNKNOWN`, not empty PASS-like values.

- [ ] **Step 5: Verify**

Run: `python -m pytest -q tests/test_repository_security_api.py tests/test_identity.py`.

- [ ] **Step 6: Commit**

Commit message: `feat: expose repository security control APIs`.

### Task 5: Extend Integration SDKs with immutable release identity

**Files:**
- Modify: `sdk/dpn_integration.py`
- Modify: `sdk/dpn_integration.ts`
- Create: `tests/test_integration_sdk_release_identity.py`
- Modify: `tests/test_program_health.py`

**Interfaces:**
- Python: `heartbeat(health=100, version=None, details=None, release=None)`.
- TypeScript: `heartbeat(health=100, version?: string, payload?: Record<string,unknown>, release?: DPNReleaseIdentity)`.
- Release fields: `commit_sha`, `release_id`, `artifact_digest`, `build_id`; all optional individually, but malformed values are rejected before sending.

- [ ] **Step 1: Write failing SDK payload tests**

Prove release identity is nested under a non-secret `release` payload key and existing callers produce the same heartbeat when `release` is omitted.

- [ ] **Step 2: Run tests to verify failure**

Run: `python -m pytest -q tests/test_integration_sdk_release_identity.py tests/test_program_health.py`.

- [ ] **Step 3: Implement Python and TypeScript release identity support**

Keep signature canonicalization unchanged because the entire serialized body is already signed.

- [ ] **Step 4: Persist observed runtime release identity**

When a valid heartbeat includes release identity, update Task 2 deployment identity without treating runtime self-report as verified release evidence.

- [ ] **Step 5: Verify backward compatibility**

Run all integration/program-health tests and TypeScript syntax/type validation used by the repository.

- [ ] **Step 6: Commit**

Commit message: `feat: correlate runtime heartbeats with release identity`.

### Task 6: Add Repository Security Center to the operator UI

**Files:**
- Modify: `app/static/index.html`
- Modify: `app/static/app.js`
- Modify: `app/static/styles.css`
- Modify: `tests/ui_behavior.test.cjs`

**Interfaces:**
- Consumes: Task 4 APIs.
- Produces: Repository Security Center view with portfolio summary, per-repo posture, gate details, current verified release, deployed/runtime version, drift state, freshness, and active exceptions.

- [ ] **Step 1: Add failing UI behavior tests**

Cover FAIL/WARNING/UNKNOWN rendering, stale collector evidence, healthy-runtime/untrusted-release split, filtering by tier/state, and rejected refresh API calls.

- [ ] **Step 2: Run UI tests to verify failure**

Run: `node --test tests/ui_behavior.test.cjs`.

- [ ] **Step 3: Add the view and data loader**

Use the existing framework-light UI patterns and DPN red/black visual language. Do not introduce a front-end framework.

- [ ] **Step 4: Add NEXUS repository/security linkage**

Selecting a DPN product should expose its repository posture and verified/deployed version without replacing existing topology functionality.

- [ ] **Step 5: Verify**

Run: `node --check app/static/app.js && node --test tests/ui_behavior.test.cjs`.

- [ ] **Step 6: Commit**

Commit message: `feat: add repository security center`.

### Task 7: Integrate critical repository findings with alerts and War Room

**Files:**
- Modify: `app/repository_security.py`
- Modify: `app/main.py`
- Modify: `tests/test_repository_security.py`
- Create: `tests/test_repository_security_alerts.py`

**Interfaces:**
- Consumes: normalized snapshots and existing alert/incident primitives.
- Produces: `evaluate_repository_security_alerts(conn, repository_id) -> list[str]`.

- [ ] **Step 1: Write deduplication/failure tests**

Tier A required-check FAIL creates one active alert. Repeated identical collection does not create duplicates. Recovery resolves/updates the alert according to existing alert lifecycle. UNKNOWN does not silently resolve a prior FAIL.

- [ ] **Step 2: Run tests and verify failure**

Run: `python -m pytest -q tests/test_repository_security_alerts.py`.

- [ ] **Step 3: Implement policy evaluation**

Create security alerts with repository/product identifiers and evidence timestamps. Do not automatically run privileged remediations.

- [ ] **Step 4: Add optional War Room escalation policy**

Use the existing critical-incident configuration; escalation must be policy-controlled and auditable.

- [ ] **Step 5: Verify**

Run repository-security, alert, automation, and War Room regression tests.

- [ ] **Step 6: Commit**

Commit message: `feat: surface critical repository security incidents`.

### Task 8: Harden Operational Control's own CI and make it the reference implementation

**Files:**
- Modify: `.github/workflows/ci.yml`
- Modify: `.github/workflows/security-gates.yml`
- Modify: `.github/workflows/dependency-audit.yml`
- Create: `.github/scripts/dpn_repository_gate.py`
- Create: `tests/test_repository_gate.py`
- Modify: `docs/REPOSITORY_SECURITY_GATES.md`
- Modify: `THIRD_PARTY_LICENSES.md`

**Interfaces:**
- Consumes: Task 1 manifest and existing test/lint/audit commands.
- Produces: local `python .github/scripts/dpn_repository_gate.py` gate used as the reference behavior for the other 16 repositories.

- [ ] **Step 1: Write repository-gate tests**

Reject mutable third-party Action refs, missing `permissions`, checkout credential persistence, unsafe `pull_request_target`, committed secret-like fixtures outside explicit test allowlists, invalid DPN control contract, and undocumented external dependency records.

- [ ] **Step 2: Run tests to verify failure**

Run: `python -m pytest -q tests/test_repository_gate.py`.

- [ ] **Step 3: Implement the self-contained gate**

The script must be standard-library Python so Node-only and mixed repos can reuse the same logic without runtime dependencies.

- [ ] **Step 4: Pin existing Actions to immutable SHAs**

Replace mutable `actions/checkout@v7`, `actions/setup-python@v7`, and `actions/setup-node@v7` refs in all three current workflows with verified full commit SHAs and comments naming the human-readable release.

- [ ] **Step 5: Harden dependency-audit workflow**

Add `persist-credentials: false`, explicit timeout, concurrency policy where appropriate, and run the repository gate before dependency audit.

- [ ] **Step 6: Add the contract/repository gate to CI**

Run it on pull requests and default-branch pushes before expensive suites.

- [ ] **Step 7: Verify the entire Operational Control repository**

Run:
`python .github/scripts/dpn_repository_gate.py`
`python -m ruff check .`
`python -m pytest -q -W error::DeprecationWarning`
`node --check app/static/app.js`
`node --test tests/ui_behavior.test.cjs`
`python -m pip_audit -r requirements.txt --strict`

Expected: PASS.

- [ ] **Step 8: Commit**

Commit message: `security: make operational control the DPN security reference`.

### Task 9: Document the control-plane operating model

**Files:**
- Modify: `docs/ARCHITECTURE.md`
- Create: `docs/REPOSITORY_SECURITY_CENTER.md`
- Create: `docs/DPN_CONTROL_CONTRACT.md`
- Create: `docs/SOURCE_TO_RUNTIME_TRUST.md`
- Modify: `README.md`

**Interfaces:**
- Consumes: Tasks 1-8.
- Produces: operator/developer documentation for onboarding, credentials, evidence states, source-to-runtime correlation, and failure behavior.

- [ ] **Step 1: Document trust boundaries and credentials**

Explicitly separate Integration Fabric secrets, GitHub read token, write/release credentials, host agent credentials, and artifact signing keys.

- [ ] **Step 2: Document onboarding**

Specify the eight-step onboarding flow from the approved architecture and include the exact manifest validation command.

- [ ] **Step 3: Document evidence semantics**

PASS/WARNING/FAIL/UNKNOWN/EXCEPTION_ACTIVE and stale evidence must be unambiguous.

- [ ] **Step 4: Run docs/reference checks**

Search for obsolete claims that runtime ONLINE implies a verified release or that arbitrary remote shell is part of the standard model; none should remain.

- [ ] **Step 5: Commit**

Commit message: `docs: document DPN repository control plane`.

## Final Verification

- [ ] Run the complete existing Operational Control validation suite.
- [ ] Run the new contract, repository-security, collector, API, SDK, alert, and UI tests.
- [ ] Run the repository gate against the branch.
- [ ] Verify the UI can render all five security states without synthetic PASS data.
- [ ] Verify a Tier A FAIL creates one alert and no privileged command.
- [ ] Verify a healthy heartbeat tied to an unverified commit displays runtime ONLINE and release trust UNKNOWN/FAIL independently.
- [ ] Open a focused implementation PR with evidence of executed commands and results.

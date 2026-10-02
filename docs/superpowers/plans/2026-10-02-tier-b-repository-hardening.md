# Tier B Repository Hardening Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Bring all six client/internet-facing Tier B repositories onto the DPN security baseline and register them as first-class DPN Operational Control systems.

**Architecture:** Reuse the Operational Control control contract and self-contained repository gate. Persistent Node/Python services get non-blocking signed runtime integration; serverless/ephemeral apps rely on engineering/release evidence plus explicit health/deployment adapters appropriate to their runtime instead of fake always-on heartbeats.

**Tech Stack:** Node.js/Next.js/TypeScript, Python desktop tooling, GitHub Actions, existing repo-native tests/builds, DPN Integration Fabric.

**Spec:** `docs/superpowers/specs/2026-10-02-dpn-repository-security-platform-design.md`

## Global Constraints

- Tier B emphasizes application security, authentication/remote-access boundaries, dependency safety, secret scanning, build correctness, and release trust.
- Every repo gets `.dpn/operational-control.json`, `.github/scripts/dpn_repository_gate.py`, and `.github/dependabot.yml`.
- Full-history secret scanning must exist through a dedicated or existing workflow.
- Add/retain CodeQL where supported and licensed; otherwise use stack-native SAST and report native CodeQL as NOT_CONFIGURED/UNKNOWN rather than PASS.
- No app receives GitHub credentials.
- Operational Control connectivity must not make a client-facing app unavailable.

## Review Focus

1. Next.js/serverless apps must not start background heartbeat loops that assume a persistent process.
2. Browser bundles must never contain Integration Fabric secrets or Operational Control write credentials.
3. Existing custom website/runtime security headers and authentication behavior must remain intact.
4. Generated dependency/security tooling must not introduce unnecessary runtime dependencies.
5. A deployment with no verified release evidence must display UNKNOWN release trust even when its HTTP health is good.

---

### Task 1: DPN Website

**Repository:** `DevelopPioneerNavigate/DPN-Website`

**Files:**
- Create: `.dpn/operational-control.json`
- Create: `.github/scripts/dpn_repository_gate.py`
- Create: `.github/dependabot.yml`
- Create: `.github/workflows/secret-scan.yml`
- Create: `lib/dpnOperationalControl.js`
- Create: `tests/operational-control.js`
- Modify: `server.js`
- Modify: `.github/workflows/ci.yml`
- Modify: `package.json`
- Modify/Create: `SECURITY.md`, `THIRD_PARTY_LICENSES.md`, `docs/DPN_OPERATIONAL_CONTROL.md`

**Interfaces:**
- Product ID: `DPN-WEBSITE`
- Tier: `B`
- Runtime Integration ID: `INT-DPN-WEBSITE`
- Preserve the current dependency-light Node server and security-header behavior.

- [ ] Write failing tests for signed non-blocking heartbeat/release identity and secret redaction.
- [ ] Add control manifest and zero-dependency server adapter.
- [ ] Wire heartbeat after server startup using environment-only OC credentials.
- [ ] Add repository gate, full-history secret scan, and Dependabot GitHub Actions updates.
- [ ] Harden current custom-checkout CI without exposing the token after checkout; retain existing tests, repo check, and production doctor.
- [ ] Add/verify SAST appropriate to the zero-dependency JavaScript server and browser code.
- [ ] Run `npm test`, `npm run repo:check`, `npm run doctor`, repository gate, and secret scan.
- [ ] Commit/open hardening PR.

### Task 2: MemeSpace

**Repository:** `DevelopPioneerNavigate/MemeSpace`

**Files:**
- Create: `.dpn/operational-control.json`
- Create: `.github/scripts/dpn_repository_gate.py`
- Create: `.github/dependabot.yml`
- Create/Modify: `.github/workflows/secret-scan.yml`
- Modify: `.github/workflows/ci.yml`
- Modify: `.github/workflows/security-gate.yml`
- Modify: `scripts/security-gate.mjs`
- Modify/Create: `THIRD_PARTY_LICENSES.md`
- Create: `docs/DPN_OPERATIONAL_CONTROL.md`
- Add server-side OC adapter at the existing server/runtime integration boundary determined by the repo's current Next/Vite runtime.

**Interfaces:**
- Product ID: `MEMESPACE`
- Tier: `B`
- Runtime Integration ID: `INT-MEMESPACE`
- No secret may be included in client bundles.
- Ephemeral/serverless deployments report release identity through deployment/release events rather than an unsafe perpetual timer.

- [ ] Add manifest/gate tests and assert OC credential names are server-only.
- [ ] Add manifest and shared repository gate.
- [ ] Pin/harden existing CI/security workflows and preserve `pnpm lint`, `typecheck`, `test`, `build`, and `security:gate`.
- [ ] Add npm/pnpm dependency auditing and Dependabot for npm + GitHub Actions.
- [ ] Add full-history secret scanning.
- [ ] Add release/deployment identity reporting compatible with the actual deployment mode; do not fake runtime ONLINE when no persistent process exists.
- [ ] Run `pnpm ci:verify`, repository gate, dependency audit, and secret scan.
- [ ] Commit/open hardening PR.

### Task 3: DPN One

**Repository:** `DevelopPioneerNavigate/DPN-One`

**Files:**
- Create: `.dpn/operational-control.json`
- Create: `.github/scripts/dpn_repository_gate.py`
- Create: `.github/dependabot.yml`
- Create: `.github/workflows/secret-scan.yml`
- Modify: `.github/workflows/ci.yml`
- Modify: `.github/workflows/codeql.yml`
- Create: `docs/DPN_OPERATIONAL_CONTROL.md`
- Modify/Create: `SECURITY.md`, `THIRD_PARTY_LICENSES.md`
- Add server-side OC adapter under the existing Next.js server boundary.

**Interfaces:**
- Product ID: `DPN-ONE`
- Tier: `B`
- Runtime Integration ID: `INT-DPN-ONE`
- Account/licensing/billing data is not heartbeat telemetry.

- [ ] Add tests that browser/client output cannot receive OC integration secrets.
- [ ] Add manifest and server-only integration/release identity path.
- [ ] Add repository gate, full-history secret scan, npm audit, Dependabot npm + GitHub Actions.
- [ ] Pin all existing CI/CodeQL Actions and set least-privilege permissions/timeouts.
- [ ] Preserve `npm run lint`, `npm run typecheck`, and `npm run build`.
- [ ] Verify CodeQL result ingestion when GitHub Code Security is available; otherwise report NOT_CONFIGURED explicitly.
- [ ] Commit/open hardening PR.

### Task 4: DPN Service Desk

**Repository:** `DevelopPioneerNavigate/DPN-Service-Desk`

**Files:**
- Create: `.dpn/operational-control.json`
- Create: `.github/scripts/dpn_repository_gate.py`
- Create: `.github/dependabot.yml`
- Modify: `.github/workflows/ci.yml`
- Modify: `.github/workflows/codeql.yml`
- Modify: `.github/workflows/dependency-review.yml`
- Modify: `.github/workflows/secret-scan.yml`
- Create: `docs/DPN_OPERATIONAL_CONTROL.md`
- Modify/Create: `SECURITY.md`, `THIRD_PARTY_LICENSES.md`
- Add server-only OC integration at the existing Next.js backend boundary.

**Interfaces:**
- Product ID: `DPN-SERVICE-DESK`
- Tier: `B`
- Runtime Integration ID: `INT-DPN-SERVICE-DESK`
- Ticket body/customer/user data is prohibited from generic heartbeat telemetry.

- [ ] Add sensitive-data boundary and server-only secret tests.
- [ ] Add manifest and runtime/release identity integration.
- [ ] Reuse existing CodeQL, dependency review, and Gitleaks coverage; pin every Action and repair permission/checkout issues rather than duplicating workflows.
- [ ] Add npm audit/Dependabot and ensure `typecheck`/build are required CI gates.
- [ ] Run all current and new validation.
- [ ] Commit/open hardening PR.

### Task 5: DPN Network Mapper

**Repository:** `DevelopPioneerNavigate/DPN-Network-Mapper`

**Files:**
- Create: `.dpn/operational-control.json`
- Create: `.github/scripts/dpn_repository_gate.py`
- Create: `.github/dependabot.yml`
- Create: `.github/workflows/secret-scan.yml`
- Create: `lib/dpn-operational-control.mjs`
- Create: `tests/operational-control.mjs`
- Modify: `server.mjs`
- Modify: `.github/workflows/ci.yml`
- Modify: `.github/workflows/release.yml`
- Modify/Create: `SECURITY.md`, `THIRD_PARTY_LICENSES.md`, `docs/DPN_OPERATIONAL_CONTROL.md`

**Interfaces:**
- Product ID: `DPN-NETWORK-MAPPER`
- Tier: `B`
- Runtime Integration ID: `INT-DPN-NETWORK-MAPPER`
- Network discovery credentials/community strings/device auth material are prohibited from telemetry.

- [ ] Add tests proving discovered device secrets and SNMP credentials cannot be serialized into heartbeat payloads.
- [ ] Add manifest and zero-dependency Node integration.
- [ ] Add repository gate, secret scan, GitHub Actions Dependabot, and stack SAST.
- [ ] Pin/harden CI/release workflows while retaining `check`, `test`, and `release-check`.
- [ ] Report topology service health counts only as aggregate safe telemetry.
- [ ] Run all mapper tests and release integrity checks.
- [ ] Commit/open hardening PR.

### Task 6: DPN Death the Developer

**Repository:** `DevelopPioneerNavigate/DPN-Death-the-Developer`

**Files:**
- Create: `.dpn/operational-control.json`
- Create: `.github/scripts/dpn_repository_gate.py`
- Create: `.github/dependabot.yml`
- Create: `.github/workflows/security-gate.yml`
- Create: `.github/workflows/secret-scan.yml`
- Create: `dpn_dtd/core/operational_control.py`
- Create: `tests/test_operational_control.py`
- Modify: `dpn_dtd/app.py`
- Modify: `.github/workflows/ci.yml`
- Modify/Create: `SECURITY.md`, `THIRD_PARTY_LICENSES.md`, `docs/DPN_OPERATIONAL_CONTROL.md`

**Interfaces:**
- Product ID: `DPN-DEATH-THE-DEVELOPER`
- Tier: `B`
- Runtime Integration ID: `INT-DPN-DTD`
- Prompts, source file contents, provider keys, browser credentials, model tokens, and command output are prohibited from generic OC telemetry.

- [ ] Write tests for strict telemetry redaction and non-fatal OC connection failure.
- [ ] Add manifest and Python OC adapter using environment/config secrets outside project source.
- [ ] Wire lifecycle telemetry at app startup/shutdown and release identity only; do not stream user code/prompt contents through the heartbeat channel.
- [ ] Upgrade current CI from mutable `checkout@v4` / `setup-python@v5` tags to verified full SHAs and `persist-credentials: false`.
- [ ] Add Bandit/pip-audit/repository gate/full-history secret scan and GitHub Actions + pip Dependabot.
- [ ] Keep existing unit/self-test and Windows runner coverage green.
- [ ] Commit/open hardening PR.

## Tier B Portfolio Verification

- [ ] Six valid Tier B control manifests appear in Operational Control.
- [ ] Browser/serverless products never expose OC secrets client-side.
- [ ] Persistent services report non-blocking runtime/release identity; ephemeral deployments use appropriate deployment evidence rather than fake heartbeats.
- [ ] All repos have secret scanning, dependency auditing where applicable, workflow-security checks, SAST, release integrity, and license records.
- [ ] Every external Action is full-SHA pinned.
- [ ] Each repo has a focused hardening PR with executed evidence.

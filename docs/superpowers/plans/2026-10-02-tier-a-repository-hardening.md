# Tier A Repository Hardening Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Apply the DPN repository-security baseline and Operational Control contract to all eight critical/high-trust Tier A repositories without weakening their existing custom gates.

**Architecture:** Each repository receives the same self-contained DPN repository gate and control manifest, then its existing CI/security/release workflows are repaired to satisfy the common baseline. Runtime integration uses the existing Operational Control Integration Fabric when the product is an application service; DPN OS uses the agent/control-plane path. Each repo gets its own branch, verification, and PR.

**Tech Stack:** GitHub Actions, standard-library Python repository gate, repo-native Node/Python/Linux checks, existing DPN release tooling.

**Spec:** `docs/superpowers/specs/2026-10-02-dpn-repository-security-platform-design.md`

## Global Constraints

- Tier A requires the strictest CI, SAST, dependency, release-integrity, and workflow-security enforcement.
- Preserve and build on existing mature controls.
- Use `.dpn/operational-control.json`; never store credentials in it.
- Copy the verified `.github/scripts/dpn_repository_gate.py` behavior from the Operational Control reference implementation; do not fork semantics per repo.
- Pin every external GitHub Action to a verified 40-character commit SHA.
- Default workflow permissions to `contents: read`.
- Runtime ONLINE and release/security PASS remain separate.
- Each repository is changed on a dedicated hardening branch and merged through a PR after green verification.

## Review Focus

1. Existing advanced release/security workflows must keep all prior behavior after SHA pinning and shared-gate insertion.
2. Repositories with zero runtime dependencies must not gain unnecessary production dependencies.
3. Runtime integration must fail open for application availability but report OC connectivity as degraded; OC unavailability must not crash the product.
4. CI secrets used only for test fixtures must be explicitly synthetic and must not trigger real credential persistence.
5. Control manifests must identify the actual repository and version source, not aspirational products/releases.

---

### Task 1: DPN Operational Control reference baseline

**Repository:** `DevelopPioneerNavigate/DPN-Operational-Control`

Execute `docs/superpowers/plans/2026-10-02-operational-control-repository-security-plane.md` first. Tier A rollout does not begin until its contract schema, repository gate, evidence model, and SDK release identity are green.

### Task 2: DPN AI

**Repository:** `DevelopPioneerNavigate/DPN-AI`

**Files:**
- Create: `.dpn/operational-control.json`
- Create: `.github/scripts/dpn_repository_gate.py`
- Create: `.github/dependabot.yml`
- Create/Modify: `.github/workflows/secret-scan.yml`
- Create: `docs/DPN_OPERATIONAL_CONTROL.md`
- Modify: `.github/workflows/ci.yml`
- Modify: `.github/workflows/security-gate.yml`
- Modify: `.github/workflows/codeql-advanced.yml`
- Modify: `.github/workflows/supply-chain.yml`
- Modify: `.github/workflows/release.yml`
- Modify: `.github/workflows/repository-health.yml`
- Modify: `.github/workflows/runtime-assurance.yml`
- Modify: `.github/workflows/android-mobile-validation.yml`
- Modify: `.github/workflows/self-hosted-windows-validation.yml`
- Modify: `.github/workflows/v8-release-gate.yml`
- Modify: `.github/workflows/v8-validation.yml`
- Modify: `.github/workflows/windows-desktop-package.yml`
- Modify: `THIRD_PARTY_LICENSES.md`
- Test: add/extend existing security-quality regression coverage for the manifest/gate.

**Interfaces:**
- Product ID: `DPN-AI`
- Tier: `A`
- Repository: `DevelopPioneerNavigate/DPN-AI`
- Runtime Integration ID: `INT-DPN-AI`
- Existing release/supply-chain evidence remains authoritative.

- [ ] Add failing tests proving the control manifest and shared repository gate are required.
- [ ] Add the manifest using the real version source and current runtime/release surfaces.
- [ ] Install the reference repository gate and run it against current workflows; record every violation before repair.
- [ ] Replace mutable Action refs with verified full SHAs and set `persist-credentials: false` on checkout where not already present.
- [ ] Ensure CI, CodeQL, security, supply-chain, runtime-assurance, mobile, desktop, v8 validation, and release workflows have least-privilege permissions and finite timeouts.
- [ ] Preserve existing SBOM/provenance/attestation generation and verify generated evidence still points to the exact release commit.
- [ ] Wire runtime/release identity into the existing DPN AI operational integration boundary without giving the app GitHub credentials.
- [ ] Run the full existing DPN AI test/security suite plus `python .github/scripts/dpn_repository_gate.py`.
- [ ] Commit and open `security/dpn-control-plane-hardening` PR with executed evidence.

### Task 3: DPN OS

**Repository:** `DevelopPioneerNavigate/DPN-OS`

**Files:**
- Create: `.dpn/operational-control.json`
- Create: `.github/scripts/dpn_repository_gate.py`
- Create: `.github/dependabot.yml`
- Create/Modify: `.github/workflows/secret-scan.yml`
- Create: `docs/DPN_OPERATIONAL_CONTROL.md`
- Modify: `.github/workflows/source-validation.yml`
- Modify: `.github/workflows/security-quality.yml`
- Modify: `.github/workflows/build-boot-test-iso.yml`
- Modify: `scripts/ci/security-gates.py`
- Modify: `docs/SUPPLY_CHAIN.md`
- Modify: `THIRD_PARTY_LICENSES.md`
- Test: extend source/security validation for the DPN control contract.

**Interfaces:**
- Product ID: `DPN-OS`
- Tier: `A`
- Repository: `DevelopPioneerNavigate/DPN-OS`
- Runtime integration mode: enrolled Operational Control agent/host plus release evidence; no unrestricted remote shell.

- [ ] Add a failing source-validation test requiring a valid Tier A control manifest.
- [ ] Add the control manifest declaring OS editions, source validation, ISO/recovery release surfaces, SBOM and signing evidence, and approved control capabilities.
- [ ] Reuse the reference repository gate and reconcile it with the repo's existing `scripts/ci/security-gates.py` so checks complement rather than duplicate/conflict.
- [ ] Pin all Actions in the three workflows and enforce checkout credential isolation.
- [ ] Keep ISO/VM/TPM/Secure Boot qualification correctly separated from source-only CI.
- [ ] Expose release commit/build identity to Operational Control through the agent/release evidence path; do not embed signing keys or OC secrets in the image source.
- [ ] Run `scripts/validate-source.sh`, security-quality tests, repository gate, and any safe source-level ISO checks.
- [ ] Commit/open the hardening PR.

### Task 4: DPN Executive Control System

**Repository:** `DevelopPioneerNavigate/DPN-Executive-Control-System`

**Files:**
- Create: `.dpn/operational-control.json`
- Create: `.github/scripts/dpn_repository_gate.py`
- Create: `.github/dependabot.yml`
- Create/Modify: `.github/workflows/secret-scan.yml`
- Create: `docs/DPN_OPERATIONAL_CONTROL.md`
- Modify: `.github/workflows/ci.yml`
- Modify: `.github/workflows/security-gate.yml`
- Modify: `.github/workflows/supply-chain.yml`
- Modify: `.github/workflows/release.yml`
- Modify: `.github/workflows/repository-health.yml`
- Modify: `.github/workflows/runtime-assurance.yml`
- Modify: `.github/workflows/apply-ecs-entrypoint-hardening.yml`
- Modify: existing ECS Operational Control integration module/link test.
- Test: existing security/runtime tests plus OC heartbeat/release identity test.

**Interfaces:**
- Product ID: `DPN-ECS`
- Tier: `A`
- Runtime Integration ID: `INT-ECS` (preserve existing identity).

- [ ] Add the manifest and tests; preserve the already-established `INT-ECS` identity.
- [ ] Add the shared repository gate and repair all workflow violations.
- [ ] Ensure Python dependency scanning uses the actual `requirements.txt` resolution and blocks known vulnerabilities at the configured threshold.
- [ ] Extend the existing ECS link to include immutable release identity in heartbeat telemetry while preserving current signed event behavior.
- [ ] Verify failure to reach OC does not prevent local ECS startup and is reported as degraded connectivity.
- [ ] Run all existing ECS tests/security gates and the repository gate.
- [ ] Commit/open the hardening PR.

### Task 5: DPN WatchTower

**Repository:** `DevelopPioneerNavigate/DPN-Watch-Tower`

**Files:**
- Create: `.dpn/operational-control.json`
- Create: `.github/scripts/dpn_repository_gate.py`
- Create: `.github/dependabot.yml`
- Create/Modify: `.github/workflows/secret-scan.yml`
- Create: `src/dpnOperationalControl.js`
- Create: `tests/operationalControl.test.js`
- Modify: `src/server.js`
- Modify: `.github/workflows/ci.yml`
- Modify: `.github/workflows/security-gate.yml`
- Modify: `.github/workflows/supply-chain.yml`
- Modify: `.github/workflows/release.yml`
- Modify: `.github/workflows/repository-health.yml`
- Modify: `.github/workflows/runtime-assurance.yml`
- Modify: `THIRD_PARTY_LICENSES.md`

**Interfaces:**
- Product ID: `DPN-WATCHTOWER`
- Tier: `A`
- Runtime Integration ID: `INT-WATCHTOWER`
- Adapter remains zero-runtime-dependency and uses Node built-ins.

- [ ] Write a failing test for signed heartbeat payload construction and non-fatal OC network failure.
- [ ] Add the control manifest and zero-dependency OC adapter using environment-provided server/integration/secret.
- [ ] Start heartbeat only when OC integration is configured; never synthesize credentials.
- [ ] Add release identity from package/version + deployment environment commit metadata.
- [ ] Add shared repository gate and harden/pin all existing workflows.
- [ ] Run existing WatchTower security tests and the new OC adapter tests.
- [ ] Commit/open the hardening PR.

### Task 6: DPN Human Resources Software

**Repository:** `DevelopPioneerNavigate/DPN-Human-Resources-Software`

**Files:**
- Create: `.dpn/operational-control.json`
- Create: `.github/scripts/dpn_repository_gate.py`
- Create: `.github/dependabot.yml`
- Create/Modify: `.github/workflows/secret-scan.yml`
- Create: `lib/dpnOperationalControl.js`
- Create: `tests/operationalControl.test.js`
- Modify: `server.js`
- Modify: `.github/workflows/ci.yml`
- Modify: `.github/workflows/security-gate.yml`
- Modify: `.github/workflows/supply-chain.yml`
- Modify: `.github/workflows/release.yml`
- Modify: `.github/workflows/repository-health.yml`
- Modify: `.github/workflows/runtime-assurance.yml`
- Modify: `THIRD_PARTY_LICENSES.md`

**Interfaces:**
- Product ID: `DPN-HR`
- Tier: `A`
- Runtime Integration ID: `INT-DPN-HR`
- Never transmit employee PII, payroll values, documents, case notes, passwords, session tokens, or encryption keys to OC heartbeat telemetry.

- [ ] Write tests proving the OC adapter only emits operational metadata and rejects/discards HR-domain sensitive fields.
- [ ] Add control manifest declaring allowed telemetry fields and explicit prohibited-sensitive-data boundary.
- [ ] Wire zero-dependency signed heartbeat after successful server startup.
- [ ] Add repository gate and harden/pin all workflows without weakening existing encrypted-storage/auth tests.
- [ ] Verify HR security regression and Linux lifecycle integration suites remain green.
- [ ] Commit/open the hardening PR.

### Task 7: DPN Workforce Time Management System

**Repository:** `DevelopPioneerNavigate/DPN-Workforce-Time-Management-System`

**Files:**
- Create: `.dpn/operational-control.json`
- Create: `.github/scripts/dpn_repository_gate.py`
- Create: `.github/dependabot.yml`
- Create/Modify: `.github/workflows/secret-scan.yml`
- Create: `lib/dpnOperationalControl.js`
- Create: `tests/operationalControl.test.js`
- Modify: `server.js`
- Modify: `.github/workflows/ci.yml`
- Modify: `.github/workflows/cross-platform-ci.yml`
- Modify: `.github/workflows/security-gate.yml`
- Modify: `.github/workflows/supply-chain.yml`
- Modify: `.github/workflows/release.yml`
- Modify: `.github/workflows/repository-health.yml`
- Modify: `.github/workflows/runtime-assurance.yml`
- Modify: `THIRD_PARTY_LICENSES.md`

**Interfaces:**
- Product ID: `DPN-WORKFORCE`
- Tier: `A`
- Runtime Integration ID: `INT-DPN-WORKFORCE`
- Workforce records and personally identifiable time/employee data are prohibited from heartbeat telemetry.

- [ ] Add sensitive-data boundary tests and non-fatal OC connectivity tests.
- [ ] Add manifest and runtime adapter.
- [ ] Add release identity without employee/workforce payload data.
- [ ] Add shared gate; pin/harden all workflows.
- [ ] Preserve existing auth/storage/application/server security tests.
- [ ] Run full tests and repository gate.
- [ ] Commit/open the hardening PR.

### Task 8: DPN Aqua Labs Point of Sale System

**Repository:** `DevelopPioneerNavigate/DPN-Aqua-Labs-Point-of-Sale-System`

**Files:**
- Create: `.dpn/operational-control.json`
- Create: `.github/scripts/dpn_repository_gate.py`
- Create: `.github/dependabot.yml`
- Create/Modify: `.github/workflows/secret-scan.yml`
- Create: `app/dpn_operational_control.py`
- Create: `tests/test_operational_control.py`
- Modify: application startup boundary used by the current PySide6 app.
- Modify: `.github/workflows/ci.yml`
- Modify: `.github/workflows/cross-platform-ci.yml`
- Modify: `.github/workflows/security-gate.yml`
- Modify: `.github/workflows/supply-chain.yml`
- Modify: `.github/workflows/release.yml`
- Modify: `.github/workflows/repository-health.yml`
- Modify: `.github/workflows/runtime-assurance.yml`
- Modify: `THIRD_PARTY_LICENSES.md`

**Interfaces:**
- Product ID: `DPN-AQUA-POS`
- Tier: `A`
- Runtime Integration ID: `INT-DPN-AQUA-POS`
- Payment/customer/loyalty transaction details, database credentials, and encryption material are prohibited from Operational Control telemetry.

- [ ] Write tests for signed heartbeat/release identity and sensitive POS data exclusion.
- [ ] Add manifest and standard-library Python integration adapter.
- [ ] Wire integration into a non-blocking startup/background lifecycle appropriate to the desktop app.
- [ ] Add shared repository gate and pin/harden all workflows.
- [ ] Keep PySide6/SQLAlchemy/report/POS release tests intact.
- [ ] Run repo-native tests, security audit, dependency audit, and repository gate.
- [ ] Commit/open the hardening PR.

## Tier A Portfolio Verification

- [ ] All eight repositories contain valid Tier A DPN control contracts.
- [ ] All external Actions in scoped workflows are full-SHA pinned.
- [ ] All checkout usage defaults to `persist-credentials: false`.
- [ ] All Tier A repos have a working CI gate, PR/push secret scan plus full-history manual/scheduled scanning, dependency analysis where applicable, Dependabot for GitHub Actions and actual package ecosystems, workflow-security gate, SAST, license record, and release-integrity path.
- [ ] Operational Control can display repository posture for all eight without treating missing evidence as PASS.
- [ ] Runtime-linked products report health/release identity without transmitting domain-sensitive data.
- [ ] DPN OS appears through agent/release evidence without introducing arbitrary remote shell.
- [ ] Each repo has its own reviewed hardening PR and evidence log.

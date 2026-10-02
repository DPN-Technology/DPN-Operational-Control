# DPN Repository Security Platform Rollout Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Execute the approved DPN repository-security and Operational Control integration architecture across all 17 active repositories.

**Architecture:** The rollout is decomposed into five independently testable implementation plans. Operational Control is built first because it defines the contract, evidence model, SDK release identity, repository-security APIs, and UI that every other repository reports into. Tier A, B, and C repositories then adopt the baseline, followed by a portfolio governance/certification pass.

**Tech Stack:** DPN Operational Control (Python/FastAPI/SQLite/Node UI), GitHub Actions, Node/Next.js, Python, Debian/DPN OS, CMake/C++, Unreal project tooling, Lua/FiveM, DPN Integration Fabric.

**Spec:** `docs/superpowers/specs/2026-10-02-dpn-repository-security-platform-design.md`

## Global Constraints

- Scope is the 17 active `DevelopPioneerNavigate` repositories in the approved spec.
- DPN Operational Control is the authoritative ecosystem control plane.
- Existing stronger controls are preserved.
- Runtime health, repository security, release trust, and deployment identity are distinct evidence dimensions.
- No control manifest contains credentials.
- No normal DPN control capability provides unrestricted arbitrary remote shell.
- All external GitHub Actions are pinned to verified full commit SHAs.
- Missing evidence is UNKNOWN/NOT_CONFIGURED, never PASS.

## Review Focus

1. Cross-plan interface drift: all repos must use control-contract schema version `1.0` and the same evidence state names.
2. Rollout ordering: repository manifests must not depend on OC APIs that have not landed yet.
3. False green state: no plan may treat unavailable GitHub features, unexecuted platform tests, or missing runtime evidence as PASS.
4. Credential boundary regression: GitHub, Integration Fabric, signing, and host credentials stay separate throughout all phases.
5. Existing behavior regression: stronger current product-specific tests/release gates remain required after hardening.

---

### Task 1: Operational Control foundation

**Plan:** `docs/superpowers/plans/2026-10-02-operational-control-repository-security-plane.md`

- [ ] Implement and verify the control contract/schema.
- [ ] Implement repository-security/release persistence and GitHub read collector.
- [ ] Add repository-security APIs, release identity in SDKs, Security Center UI, and alert integration.
- [ ] Harden Operational Control's own CI and make it the reference repository.
- [ ] Merge only after the full OC regression/security suite is green.

### Task 2: Tier A critical repositories

**Plan:** `docs/superpowers/plans/2026-10-02-tier-a-repository-hardening.md`

- [ ] Harden DPN AI.
- [ ] Harden DPN OS.
- [ ] Harden DPN Executive Control System.
- [ ] Harden DPN WatchTower.
- [ ] Harden DPN Human Resources Software.
- [ ] Harden DPN Workforce Time Management System.
- [ ] Harden DPN Aqua Labs Point of Sale System.
- [ ] Verify all Tier A products appear correctly in Operational Control.

### Task 3: Tier B client/internet-facing repositories

**Plan:** `docs/superpowers/plans/2026-10-02-tier-b-repository-hardening.md`

- [ ] Harden DPN Website.
- [ ] Harden MemeSpace.
- [ ] Harden DPN One.
- [ ] Harden DPN Service Desk.
- [ ] Harden DPN Network Mapper.
- [ ] Harden DPN Death the Developer.
- [ ] Verify persistent vs serverless runtime reporting is represented correctly in Operational Control.

### Task 4: Tier C simulation/content repositories

**Plan:** `docs/superpowers/plans/2026-10-02-tier-c-repository-hardening.md`

- [ ] Harden DPN War Simulator.
- [ ] Harden DPN Tool & Die Simulator.
- [ ] Harden DPN QB FiveM Scripts.
- [ ] Verify build/release evidence without inventing runtime ONLINE state.

### Task 5: Portfolio governance and certification

**Plan:** `docs/superpowers/plans/2026-10-02-dpn-portfolio-governance-verification.md`

- [ ] Register/verify all 17 repositories as one portfolio.
- [ ] Normalize governance, Dependabot, secret/SAST/dependency evidence, and action pinning.
- [ ] Verify release/SBOM/provenance integrity.
- [ ] Document branch/ruleset targets that cannot be enforced through available GitHub integration actions.
- [ ] Run final 17-repository audit and publish evidence in Operational Control.

## Execution Rule

Each repository change uses a dedicated hardening branch and focused pull request. A later phase may begin for an independent repository after the interfaces it consumes from Operational Control are merged and stable, but no repo may be marked complete until its native tests plus the DPN repository gate are green.

## Completion Definition

The rollout is complete only when all 17 repositories are visible in DPN Operational Control with explicit repository-security posture, release trust, evidence freshness, and runtime/deployment identity where applicable; all machine-verifiable required gates are green or visibly covered by an active documented exception; and unverifiable GitHub settings remain explicitly marked UNVERIFIED rather than synthetic PASS.

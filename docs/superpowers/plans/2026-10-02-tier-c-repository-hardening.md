# Tier C Repository Hardening Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Apply the DPN security, supply-chain, and Operational Control registration baseline to the three game/content/simulation repositories without forcing inappropriate always-on runtime behavior.

**Architecture:** Tier C projects are tied into Operational Control primarily through repository/security/release evidence. Runtime integration is optional and only added where a persistent managed service genuinely exists. Build/simulation/content validation remains the primary product-specific truth gate.

**Tech Stack:** Python, CMake/C++, Unreal Engine project metadata, Lua/FiveM resources, GitHub Actions, standard-library Python repository gate.

**Spec:** `docs/superpowers/specs/2026-10-02-dpn-repository-security-platform-design.md`

## Global Constraints

- Every repo gets a valid `.dpn/operational-control.json`, shared repository gate, Dependabot configuration, secret scanning, and release integrity evidence appropriate to the project.
- Do not invent an always-on runtime heartbeat for a game/content repo that is not deployed as a persistent service.
- Build and simulation correctness must remain separate from presentation-layer qualification.
- FiveM grouped public-safety suites must remain structurally intact.
- External Actions must use verified immutable SHAs and least-privilege permissions.

## Review Focus

1. Unreal-engine absence in GitHub-hosted CI must not be treated as proof the presentation layer works.
2. Large binary/game assets must not be scanned in ways that create false-positive secret storms or unbounded CI cost.
3. FiveM runtime configuration and secrets must remain excluded while resource manifests/referenced files remain complete.
4. Simulation releases must point to the exact tested core commit.
5. Repo registration must not claim runtime ONLINE when no managed runtime exists.

---

### Task 1: DPN War Simulator

**Repository:** `DevelopPioneerNavigate/DPN-War-Simulator`

**Files:**
- Create: `.dpn/operational-control.json`
- Create: `.github/scripts/dpn_repository_gate.py`
- Create: `.github/dependabot.yml`
- Create: `.github/workflows/secret-scan.yml`
- Modify: `.github/workflows/ci.yml`
- Modify: `.github/workflows/cross-platform-ci.yml`
- Modify: `.github/workflows/security-gate.yml`
- Modify: `.github/workflows/supply-chain.yml`
- Modify: `.github/workflows/release.yml`
- Modify: `.github/workflows/repository-health.yml`
- Modify: `.github/workflows/runtime-assurance.yml`
- Modify/Create: `SECURITY.md`, `THIRD_PARTY_LICENSES.md`, `docs/DPN_OPERATIONAL_CONTROL.md`

**Interfaces:**
- Product ID: `DPN-WAR-SIMULATOR`
- Tier: `C`
- Operational Control runtime mode: `release-observed` unless a persistent multiplayer/service component is later introduced.

- [ ] Add a failing manifest/repository-gate test.
- [ ] Add control manifest declaring Python simulation/build surfaces and release-only OC registration.
- [ ] Add shared gate, full-history secret scan, GitHub Actions + pip Dependabot.
- [ ] Pin/harden all existing workflows without weakening simulation tests or packaging checks.
- [ ] Keep PyInstaller as build-only tooling and audit it through the build dependency path.
- [ ] Ensure release manifest/checksums/SBOM identify the exact commit.
- [ ] Run all existing simulator CI/security/release validation plus the repository gate.
- [ ] Commit/open hardening PR.

### Task 2: DPN Tool & Die Simulator

**Repository:** `DevelopPioneerNavigate/DPN-Tool-Die-Simulator`

**Files:**
- Create: `.dpn/operational-control.json`
- Create: `.github/scripts/dpn_repository_gate.py`
- Create: `.github/dependabot.yml`
- Create: `.github/workflows/secret-scan.yml`
- Create: `.github/workflows/security-gate.yml`
- Create: `docs/DPN_OPERATIONAL_CONTROL.md`
- Modify: `.github/workflows/core-simulation-ci.yml`
- Modify/Create: `SECURITY.md`, `THIRD_PARTY_LICENSES.md`, `docs/RELEASE_PROCESS.md`
- Modify existing CMake test configuration only where required to expose deterministic CI results.

**Interfaces:**
- Product ID: `DPN-TOOL-DIE-SIMULATOR`
- Tier: `C`
- Operational Control runtime mode: `release-observed`.
- Portable deterministic C++ simulation core is the CI truth boundary; Unreal 5.8.x validation remains a separate Windows/engine qualification.

- [ ] Add manifest and repository-gate validation.
- [ ] Harden/pin core simulation CI.
- [ ] Add a security workflow that runs repository gate, secret scan, dependency/license checks, and C/C++ static checks available without Unreal.
- [ ] Add CMake configure/build/CTest as required merge checks.
- [ ] Generate release checksums and provenance tied to the tested commit.
- [ ] Document Unreal qualification as UNKNOWN/NOT_RUN until Windows + Unreal validation is actually executed; never convert core CTest PASS into Unreal PASS.
- [ ] Run CMake/CTest, repository gate, secret scan, and static checks.
- [ ] Commit/open hardening PR.

### Task 3: DPN QB FiveM Scripts

**Repository:** `DevelopPioneerNavigate/DPN-QB-FiveM-Scripts`

**Files:**
- Create: `.dpn/operational-control.json`
- Create: `.github/scripts/dpn_repository_gate.py`
- Create: `.github/dependabot.yml`
- Create: `.github/workflows/secret-scan.yml`
- Modify: `.github/workflows/dpn-quality-gate.yml`
- Modify: `.github/workflows/dpn-build-release.yml`
- Modify: `.github/workflows/dpn-auto-script-index.yml`
- Modify: `.github/workflows/dpn-pr-resource-summary.yml`
- Modify: `.github/workflows/dpn-weekly-repo-check.yml`
- Modify: `tools/dpn_repo_validator.py`
- Modify/Create: `SECURITY.md`, `THIRD_PARTY_LICENSES.md`, `docs/DPN_OPERATIONAL_CONTROL.md`

**Interfaces:**
- Product ID: `DPN-QB-FIVEM-SCRIPTS`
- Tier: `C`
- Runtime mode: `repository-library`; no global runtime heartbeat for the library itself.
- Existing 45-resource catalog and grouped emergency-services suite remain structurally intact.

- [ ] Extend validator tests to require a valid control manifest and prohibit tracked runtime secrets/config credentials.
- [ ] Add manifest declaring repository-library mode and release/package evidence.
- [ ] Add shared repository gate and full-history secret scan.
- [ ] Pin/harden all five existing workflows and preserve index/release/PR-summary behavior.
- [ ] Extend `tools/dpn_repo_validator.py` to validate `fxmanifest.lua`/legacy manifests, duplicate resource names, referenced files, grouped-suite structure, and secret/config exclusions without deleting valid grouped resources.
- [ ] Add dependency/license inventory for bundled third-party assets/libraries where applicable.
- [ ] Ensure release artifacts include resource index, checksums, and commit identity.
- [ ] Run DPN quality gate, repository validator, secret scan, and release packaging verification.
- [ ] Commit/open hardening PR.

## Tier C Portfolio Verification

- [ ] All three repositories appear in Operational Control with repository/security/release evidence.
- [ ] None falsely advertises runtime ONLINE when no managed runtime exists.
- [ ] War Simulator release evidence maps to tested source.
- [ ] Tool & Die core C++ qualification and Unreal qualification are represented separately.
- [ ] FiveM resource structure and manifests remain valid.
- [ ] All external Actions are full-SHA pinned.
- [ ] Every Tier C repo has a focused hardening PR and evidence log.

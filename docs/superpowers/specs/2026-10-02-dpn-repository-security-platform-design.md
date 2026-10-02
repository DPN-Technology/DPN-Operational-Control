# DPN Repository Security Platform Design

**Status:** Approved design baseline  
**Date:** 2026-10-02  
**Owner:** DPN Technology  
**Scope:** All active repositories under `DevelopPioneerNavigate`

## 1. Goal

Establish a consistent, production-grade engineering and security baseline across the DPN repository portfolio without flattening repo-specific architecture, workflows, or product behavior.

The platform must make insecure or broken changes harder to merge, increase confidence in releases, improve supply-chain traceability, and clearly separate DPN-owned code from third-party dependencies.

## 2. Repositories in Scope

1. DPN-Aqua-Labs-Point-of-Sale-System
2. DPN-War-Simulator
3. DPN-Executive-Control-System
4. DPN-Watch-Tower
5. DPN-Human-Resources-Software
6. DPN-Workforce-Time-Management-System
7. DPN-AI
8. DPN-QB-FiveM-Scripts
9. MemeSpace
10. DPN-Death-the-Developer
11. DPN-Website
12. DPN-Operational-Control
13. DPN-One
14. DPN-Service-Desk
15. DPN-OS
16. DPN-Tool-Die-Simulator
17. DPN-Network-Mapper

Archived repositories are out of scope unless explicitly reactivated.

## 3. Design Principles

### 3.1 Shared baseline, stack-specific enforcement

Every repository receives the same minimum security and governance floor, while implementation details depend on the repository's technology and runtime.

### 3.2 Preserve stronger existing controls

Existing security, CI, release, supply-chain, or runtime validation already stronger than this baseline must be retained and integrated. The hardening project must not replace mature repo-specific controls with weaker generic workflows.

### 3.3 Fail closed on material security defects

A required gate should fail when it finds a material defect such as:
- failing tests or build validation;
- committed secrets or private keys;
- known vulnerable dependencies above the configured severity threshold;
- unsafe GitHub Actions permissions;
- mutable or unapproved third-party Actions;
- missing release integrity evidence;
- malformed manifests or packaging metadata;
- violated repository-specific security invariants.

### 3.4 Keep development practical

Security gates must be actionable, deterministic, and reasonably fast. Expensive or platform-specific checks may run on release or manual workflows instead of every push when that preserves useful feedback speed.

### 3.5 Least privilege

GitHub Actions workflows should default to `contents: read` or narrower permissions and explicitly elevate only the individual jobs that require writes, attestations, packages, pull-request metadata, or security event submission.

### 3.6 Immutable CI dependencies

Third-party Actions should be pinned to immutable full commit SHAs. Checkout steps should set `persist-credentials: false` unless a narrowly documented write operation requires otherwise.

## 4. Baseline Repository Controls

### 4.1 Continuous integration

Each repository must have a primary CI workflow that:
- runs on pull requests and pushes to the protected default branch;
- validates syntax or compilation;
- runs the repository's existing automated tests;
- runs linting and type checking where the stack supports them;
- enforces a finite timeout for each job;
- uses concurrency cancellation for superseded non-release runs where safe;
- avoids repository writes during untrusted pull-request validation;
- emits understandable failure output.

### 4.2 Secret scanning

Each repository must have an automated secret-scanning gate capable of detecting:
- common API tokens;
- private keys and certificates containing private material;
- cloud credentials;
- GitHub tokens;
- database passwords and connection strings;
- OAuth/client secrets;
- `.env` or runtime configuration leakage;
- DPN-specific high-entropy secrets and integration credentials.

Where native GitHub secret scanning is unavailable or insufficient, the repository must use a commercial-use-compatible scanner in CI. Full-history scanning should be available through a scheduled or manually triggered workflow.

### 4.3 Static application security testing

Repositories written in languages supported by CodeQL should use CodeQL where the repository plan supports GitHub Code Security. Where native CodeQL submission is unavailable, stack-native static analysis must still run so private repositories do not lose SAST coverage.

Language-appropriate analysis should include, where applicable:
- JavaScript/TypeScript static analysis;
- Python security analysis;
- C/C++ analysis;
- shell/static script validation;
- Lua/resource validation for FiveM content.

### 4.4 Dependency vulnerability scanning

Dependency-bearing repositories must scan direct and transitive dependencies using stack-native tooling, including as applicable:
- npm audit;
- pip-audit;
- Python package metadata checks;
- lockfile consistency;
- GitHub dependency review when available.

A newly introduced known vulnerability at the configured blocking severity should fail the pull request unless a documented exception exists.

### 4.5 GitHub Actions workflow security

All repositories with GitHub Actions must validate their own workflow files.

The workflow-security gate must identify at minimum:
- third-party Actions not pinned to full commit SHAs;
- checkout with persisted credentials when not needed;
- excessive top-level or job-level permissions;
- unsafe `pull_request_target` patterns;
- untrusted input interpolated directly into shell commands;
- writable tokens exposed to untrusted code;
- unbounded job execution;
- secret disclosure risks;
- artifact handling that crosses trust boundaries unsafely.

### 4.6 Repository hygiene

Each repository should contain, where applicable:
- `SECURITY.md`;
- `CONTRIBUTING.md`;
- pull-request template;
- `CODEOWNERS` for security-sensitive or release-critical areas;
- documented release process;
- documented required CI/security gates;
- clear supported runtime/toolchain versions;
- meaningful `.gitignore`;
- explicit handling for generated files and runtime data.

### 4.7 Third-party software and licensing

DPN-owned source must remain clearly distinguishable from third-party components.

Repositories that consume external components must maintain `THIRD_PARTY_LICENSES.md` or an equivalent machine-/human-readable dependency and license record. New dependencies must be commercially usable for the intended DPN product unless an explicit exception is documented.

### 4.8 Supply-chain evidence

Release-producing repositories should generate or maintain:
- release manifest;
- SHA-256 checksums;
- dependency inventory or SBOM;
- build provenance;
- immutable source commit reference;
- artifact attestation when supported by the release environment.

Generated evidence must be tied to the actual release commit.

### 4.9 Release gating

A repository may only advertise a release as DPN-verified when:
- required CI passes;
- required security gates pass;
- release-specific tests pass;
- package or artifact integrity checks pass;
- release metadata matches source;
- known blocking security findings are resolved or explicitly accepted.

## 5. Stack Profiles

### 5.1 Node.js / JavaScript / TypeScript

Applies to repositories including DPN-Watch-Tower, DPN-Workforce-Time-Management-System, MemeSpace, DPN-Website, DPN-One, DPN-Service-Desk, and DPN-Network-Mapper where applicable.

Expected gates:
- deterministic dependency install;
- syntax/build validation;
- repository test suite;
- linting where configured;
- TypeScript type checking where applicable;
- `npm audit` or equivalent dependency vulnerability scan;
- secret scan;
- workflow-security scan;
- CodeQL or equivalent JavaScript/TypeScript SAST where supported;
- package/release integrity checks.

Zero-dependency Node applications should not gain unnecessary runtime dependencies merely to satisfy CI.

### 5.2 Python

Applies to repositories including DPN-Aqua-Labs-Point-of-Sale-System, DPN-War-Simulator, DPN-Executive-Control-System, DPN-AI, DPN-Operational-Control, and DPN-Death-the-Developer where applicable.

Expected gates:
- supported Python-version matrix appropriate to the repo;
- dependency installation in an isolated environment;
- source compile/import validation;
- unit/integration tests;
- Ruff or equivalent correctness linting when compatible with existing code;
- Bandit or equivalent Python SAST where useful;
- pip-audit;
- secret scan;
- workflow-security scan;
- CodeQL or equivalent Python SAST where supported.

### 5.3 DPN OS

DPN OS retains its specialized release model.

Expected gates include:
- source validation;
- shell and Python syntax/static checks;
- security workflow validation;
- trust-policy invariants;
- update/recovery/PKI regression tests;
- supply-chain and SBOM validation;
- ISO source/structure checks;
- release-only VM/boot qualification;
- action pinning and least-privilege validation.

Hardware, Secure Boot, TPM, and disposable-system qualification remain separate from source-only CI when they cannot be faithfully executed in GitHub-hosted runners.

### 5.4 Tool & Die Simulator

Expected gates:
- CMake configure;
- C++ core compile;
- CTest regression suite;
- static-analysis-compatible source checks;
- secret/workflow scanning;
- asset/package sanity checks;
- Windows/Unreal-specific validation where runners and licensing permit it.

Portable deterministic simulation tests remain the required cross-platform truth gate. Unreal presentation-layer qualification remains a separate Windows engine validation boundary.

### 5.5 FiveM scripts

Expected gates:
- Lua/resource syntax validation where practical;
- `fxmanifest.lua` / legacy manifest integrity;
- duplicate resource-name detection;
- referenced-file existence;
- prohibited runtime-secret/config detection;
- grouped-suite structural integrity;
- security-sensitive pattern scanning;
- release/package manifest validation.

## 6. Repository-Specific Priority Classes

### Tier A — Critical / high-trust systems

- DPN-AI
- DPN-OS
- DPN-Operational-Control
- DPN-Executive-Control-System
- DPN-Watch-Tower
- DPN-Human-Resources-Software
- DPN-Workforce-Time-Management-System
- DPN-Aqua-Labs-Point-of-Sale-System

These repositories receive the strictest CI, SAST, dependency, release-integrity, and workflow-security enforcement.

### Tier B — Internet-facing / client-facing software

- DPN-Website
- MemeSpace
- DPN-One
- DPN-Service-Desk
- DPN-Network-Mapper
- DPN-Death-the-Developer

These repositories receive strong application-security, dependency, secret, browser/build, and release gates, with extra attention to authentication, remote access, input handling, and deployment configuration.

### Tier C — Games / content / simulation repositories

- DPN-War-Simulator
- DPN-Tool-Die-Simulator
- DPN-QB-FiveM-Scripts

These repositories retain full secret/workflow/supply-chain protection while emphasizing build, packaging, simulation, asset, and content-specific validation.

Priority class controls rollout order and review depth, not whether the baseline applies.

## 7. Branch and Pull-Request Strategy

Hardening work should be performed on dedicated security branches and merged through pull requests.

Per-repository rollout:
1. inventory existing workflows and repository-specific checks;
2. preserve mature controls;
3. add missing baseline gates;
4. run the existing and new validation;
5. repair failures caused by the hardening change;
6. open a focused security-hardening PR;
7. require green checks before merge.

Direct-to-`main` writes are not the default rollout method.

## 8. Branch Protection / Ruleset Target

Where supported through GitHub repository settings, default branches should eventually enforce:
- pull requests before merge;
- required status checks;
- stale review dismissal where appropriate;
- conversation resolution;
- blocked force pushes;
- blocked branch deletion;
- required signed commits if DPN adopts signing operationally;
- restricted bypass to explicitly authorized administrators.

Because the installed GitHub integration may not expose branch-protection/ruleset mutation, repository files must document the desired settings and flag any settings that require manual GitHub configuration.

## 9. Security Exceptions

A gate exception must be explicit and documented.

An exception record should contain:
- affected repository;
- failing rule/finding;
- justification;
- risk;
- temporary mitigation;
- owner;
- expiration/review date.

Permanent silent suppression of a material security finding is not acceptable.

## 10. Rollout Order

### Phase 1 — Normalize critical repositories
DPN-AI, DPN-OS, DPN-Operational-Control, DPN-Executive-Control-System, DPN-Watch-Tower, DPN-Human-Resources-Software, DPN-Workforce-Time-Management-System, DPN-Aqua-Labs-Point-of-Sale-System.

### Phase 2 — Harden client and internet-facing repositories
DPN-Website, MemeSpace, DPN-One, DPN-Service-Desk, DPN-Network-Mapper, DPN-Death-the-Developer.

### Phase 3 — Harden simulation/content repositories
DPN-War-Simulator, DPN-Tool-Die-Simulator, DPN-QB-FiveM-Scripts.

### Phase 4 — Portfolio verification
Re-audit all 17 repositories for baseline consistency, unresolved exceptions, action pinning, release evidence, stale workflows, and remaining security gaps.

## 11. Success Criteria

The rollout is complete when every in-scope repository has:
- a working primary CI gate;
- automated secret scanning;
- dependency vulnerability analysis when dependencies exist;
- workflow-security validation;
- SAST appropriate to its language and GitHub feature availability;
- repository governance/security documentation;
- third-party license/dependency tracking when external code is consumed;
- release-integrity controls appropriate to whether the repo produces artifacts;
- no known unreviewed security-hardening regression;
- a documented list of GitHub settings that must be enforced outside repository code.

Portfolio-level success additionally requires that stronger existing controls remain intact and that the shared baseline can evolve without forcing every repository into the same technology stack.

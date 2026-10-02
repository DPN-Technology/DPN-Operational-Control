# DPN Portfolio Governance and Verification Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Finish the DPN hardening rollout by verifying all 17 repositories as one managed portfolio, enforcing consistent governance evidence, and making Operational Control the authoritative portfolio view.

**Architecture:** Operational Control maintains a bootstrap registry of expected DPN repositories, reads each repo's own control contract as the source of product-specific truth, and reports configuration/evidence gaps explicitly. Repository settings unavailable through the installed GitHub connector are documented as required manual settings rather than falsely marked complete.

**Tech Stack:** DPN Operational Control Python/FastAPI/SQLite, GitHub read API, GitHub Actions, per-repo control contracts and repository gates.

**Spec:** `docs/superpowers/specs/2026-10-02-dpn-repository-security-platform-design.md`

## Global Constraints

- Portfolio scope is exactly the 17 active repositories listed in the approved spec unless a new repo is explicitly onboarded.
- Missing evidence is UNKNOWN/NOT_CONFIGURED, never PASS.
- Branch-protection/ruleset settings that cannot be read or written with available integration capabilities remain documented/manual verification items.
- Every repo must preserve stronger repo-specific security gates.
- Security exceptions require owner, justification, mitigation, and review/expiry date.

## Review Focus

1. A repository renamed/moved or made inaccessible must show a clear registry error rather than disappear from the portfolio.
2. Duplicate `product_id` or repository identities must block onboarding.
3. A branch with green CI but stale default-branch evidence must not be shown as current verified release posture.
4. Manual GitHub settings must never be auto-marked PASS just because repository files are correct.
5. Active exceptions must not downgrade FAIL evidence into PASS; they remain visible as EXCEPTION_ACTIVE with expiry.

---

### Task 1: Create the authoritative DPN repository bootstrap registry

**Files:**
- Create: `config/managed_repositories.json`
- Create: `tests/test_managed_repository_registry.py`
- Modify: `app/repository_security.py`

**Interfaces:**
- Produces: `load_managed_repository_registry(path: Path) -> list[ManagedRepositorySeed]`.
- Registry contains repository full name and expected product ID only; detailed runtime/security metadata comes from each repo's `.dpn/operational-control.json`.

- [ ] Write tests for all 17 expected repositories, duplicate detection, invalid owner/name, and missing product ID.
- [ ] Add the 17-repo registry.
- [ ] Implement idempotent bootstrap registration that never overwrites contract-derived metadata with stale registry values.
- [ ] Run tests and commit `feat: register DPN repository portfolio`.

### Task 2: Add portfolio audit and evidence export

**Files:**
- Create: `tools/portfolio_security_audit.py`
- Create: `tests/test_portfolio_security_audit.py`
- Create: `docs/PORTFOLIO_SECURITY_VERIFICATION.md`

**Interfaces:**
- Produces CLI exit code 0 only when required machine-verifiable gates are present/green; manual-settings gaps are emitted distinctly and do not masquerade as verified.
- Supports JSON evidence export for archival.

- [ ] Write failing tests for PASS, FAIL, UNKNOWN, stale evidence, expired exception, and inaccessible repository.
- [ ] Implement audit over the Operational Control repository-security model.
- [ ] Include per-repo CI, SAST, secret scan, dependencies, workflow security, release integrity, SBOM, licenses, contract validity, runtime/release drift, and evidence freshness.
- [ ] Emit a machine-readable report with collection timestamp and immutable repository/commit identifiers.
- [ ] Run tests and commit `feat: audit DPN repository portfolio`.

### Task 3: Normalize governance files across all repositories

**Repositories:** all 17.

**Files per repository, create or update as applicable:**
- `SECURITY.md`
- `CONTRIBUTING.md`
- `.github/PULL_REQUEST_TEMPLATE.md`
- `.github/CODEOWNERS`
- `.github/dependabot.yml`
- `THIRD_PARTY_LICENSES.md` or documented equivalent
- `docs/DPN_OPERATIONAL_CONTROL.md`

**Interfaces:**
- CODEOWNERS must protect security/release-critical paths without inventing nonexistent GitHub teams.
- Dependabot includes `github-actions` everywhere and the repo's actual package ecosystems where lock/manifests exist.

- [ ] For each repo, test the repository gate against governance requirements.
- [ ] Add/update governance files using actual project commands and paths.
- [ ] Verify no documentation claims features/security checks that are not present.
- [ ] Commit governance changes in the repo's existing hardening PR rather than opening unrelated duplicate PRs.

### Task 4: Verify action pinning and workflow least privilege portfolio-wide

**Repositories:** all 17.

**Files:** every `.github/workflows/*.yml` / `.yaml` file plus each repo's `.github/scripts/dpn_repository_gate.py`.

- [ ] Run each repository gate and collect every workflow-security failure.
- [ ] Replace every mutable third-party Action reference with a verified 40-character SHA plus version comment.
- [ ] Enforce explicit `permissions` and checkout `persist-credentials: false` unless the job documents a required write.
- [ ] Reject unsafe `pull_request_target` + untrusted checkout combinations and direct untrusted expression interpolation into shell.
- [ ] Add finite job timeouts and concurrency cancellation where safe.
- [ ] Re-run all repo-native workflow/security validation before commit.

### Task 5: Verify SAST, secret, and dependency coverage

**Repositories:** all 17.

- [ ] Confirm every repo has stack-appropriate SAST. Use CodeQL where supported/available; otherwise record native CodeQL as NOT_CONFIGURED and require stack-native SAST.
- [ ] Confirm every repo has full-history secret scanning on manual/scheduled path and PR/push secret scanning appropriate to the repo.
- [ ] Confirm dependency-bearing repos run npm audit/pip-audit or equivalent and have Dependabot ecosystem entries.
- [ ] Confirm zero-dependency repos are not forced to add runtime packages.
- [ ] Confirm C++/Lua/shell content has appropriate static/content validation rather than irrelevant npm/pip checks.
- [ ] Store evidence in Operational Control.

### Task 6: Verify supply-chain and release integrity

**Repositories:** every release-producing repo.

- [ ] Verify release artifacts identify immutable source commit/tag.
- [ ] Verify SHA-256 checksums/manifest generation where artifacts are distributed.
- [ ] Verify SBOM/dependency inventory is generated or explicitly NOT_APPLICABLE for repos with no distributable dependency graph.
- [ ] Verify provenance/attestation where supported by the release path.
- [ ] Verify signing credentials are not repository/runtime integration credentials.
- [ ] Verify Operational Control correlates current verified release with deployed/runtime identity without trusting self-reported heartbeat as verification.

### Task 7: Define GitHub branch/ruleset configuration runbook

**Files:**
- Create: `docs/GITHUB_REPOSITORY_PROTECTION.md`
- Create: `config/repository_protection_targets.json`
- Create: `tests/test_repository_protection_targets.py`

**Interfaces:**
- Per repo target fields: `require_pull_request`, `required_checks`, `require_conversation_resolution`, `block_force_push`, `block_deletion`, `signed_commits_target`, `bypass_policy`.
- Manual verification state: `UNVERIFIED | VERIFIED | GAP`.

- [ ] Write tests requiring a target entry for all 17 repositories.
- [ ] Define required status-check names from each actual hardening workflow.
- [ ] Mark settings the connector cannot read/write as UNVERIFIED until a human verifies them in GitHub.
- [ ] Document exact GitHub UI/API settings to apply; do not claim they are active without evidence.
- [ ] Commit `docs: define DPN repository protection targets`.

### Task 8: Add Operational Control portfolio view and drift reporting

**Files:**
- Modify: `app/repository_security.py`
- Modify: `app/main.py`
- Modify: `app/static/index.html`
- Modify: `app/static/app.js`
- Modify: `app/static/styles.css`
- Modify: `tests/ui_behavior.test.cjs`
- Create: `tests/test_portfolio_security_api.py`

**Interfaces:**
- Produces portfolio summary counts by tier/state and explicit drift conditions:
  - source drift;
  - unverified deployment;
  - outdated verified release;
  - stale security evidence;
  - expired exception;
  - missing required gate.

- [ ] Write API/UI tests for all drift states and all five security states.
- [ ] Add portfolio summary endpoint and UI cards/filtering.
- [ ] Ensure clicking a repo opens its security/release/runtime evidence rather than only a score.
- [ ] Add alert links when a Tier A failure has an active OC alert/War Room incident.
- [ ] Run Python/UI tests and commit `feat: add portfolio security verification view`.

### Task 9: Final 17-repository certification pass

- [ ] Run each repository's native CI/test commands locally or through its hardening PR workflow.
- [ ] Run `dpn_repository_gate.py` in every repository.
- [ ] Run Operational Control portfolio audit.
- [ ] Resolve every machine-verifiable FAIL introduced by hardening.
- [ ] Record pre-existing product failures separately; do not hide them to make gates green.
- [ ] Verify all 17 control manifests are readable by Operational Control.
- [ ] Verify Tier A alerts behave as designed.
- [ ] Verify no active control manifest contains credentials.
- [ ] Verify third-party license records exist where external components are consumed.
- [ ] Produce final evidence report in `docs/PORTFOLIO_SECURITY_VERIFICATION.md`.
- [ ] Merge hardening PRs only after their required checks are green.

## Completion Definition

The portfolio is complete only when Operational Control can show all 17 repositories, their current evidence freshness, security gates, verified release state, deployed/runtime identity where applicable, and explicit configuration gaps. A repository with missing GitHub settings, missing security evidence, or an unverified deployment must remain visibly incomplete instead of receiving a synthetic passing status.

# DPN Operational Control — A-to-Z Engineering Overhaul

**Execution target:** GitHub Copilot Agent (repository-wide, autonomous implementation)
**Base branch:** `main`
**Working branch:** `development/a-to-z-application-overhaul`
**Objective:** Bring the complete DPN Operational Control application to a coherent, maintainable, secure, tested, documented, and release-ready state.

> This is an implementation assignment, not a request for an audit report or a list of suggestions. Inspect the real repository, make the necessary changes, run the available checks, repair failures caused by the work, and continue iterating until the defined exit criteria are met. Do not stop after producing a plan.

## 1. Mission and operating rules

Perform a complete A-to-Z review of the application and every component required to build, run, operate, secure, test, package, and maintain it. Treat the repository as one integrated product with multiple execution surfaces—not as unrelated folders.

Work in small, coherent, reviewable commits. Keep the branch rebased or synchronized with the latest `main` when safe; never rewrite shared history or force-push. Do not merge this PR. Do not bypass, disable, weaken, or fake CI, security, quality, licensing, or test gates to make checks green.

Before changing a subsystem:
1. Map its entry points, dependencies, data flow, contracts, configuration, persistence, and consumers.
2. Read the existing implementation and tests; identify intended behavior from code, docs, schemas, manifests, and integration contracts.
3. Record the defect or maintenance problem and the evidence for the proposed change.
4. Make the smallest sound change that fixes the root cause without breaking supported behavior.
5. Add or update regression tests and documentation.
6. Run the narrow tests first, then relevant full-suite checks.

Do not invent functionality, claim tests passed when they were not run, or silently remove a feature because it is difficult to understand. If behavior is ambiguous, preserve compatibility and document the uncertainty. If an external service, hardware device, credential, or platform is unavailable, build deterministic mocks or safe test doubles where appropriate and clearly record the unverified portion.

## 2. Establish the true product baseline

Inspect the entire tracked repository, including hidden configuration and workflow files. Identify:
- All application entry points and runtime modes.
- Python modules, desktop shell, web UI/static assets, agent/service components, SDKs, integrations, schemas, configuration, scripts, build/package assets, tests, and documentation.
- Runtime and development dependencies, optional/platform-specific dependencies, and transitive risk.
- Public interfaces: HTTP routes, request/response models, events, SDK methods, manifests, config keys, CLI/script parameters, persisted data formats, and identity/authentication flows.
- Current test coverage, CI jobs, release process, packaging process, and known TODO/FIXME/temporary compatibility paths.

Create a concise, accurate system map and use it to drive implementation. Compare documentation against actual code and correct stale or contradictory statements. Establish a baseline by running existing checks before broad refactoring; capture failures as baseline findings rather than attributing pre-existing failures to new changes.

## 3. Full application and architecture review

Review every production path, not only the most visible UI:
- Core application lifecycle, startup/shutdown, dependency wiring, configuration loading, logging, error handling, and health/readiness.
- Control server, API routing, validation, authorization, authentication, identity, session/token handling, and security boundaries.
- Repository/security collection, GitHub integration, program health, automation fabric, topology, linked program health, war-room and operational workflows.
- Windows desktop experience, desktop startup, packaging, Windows service installation/removal, background agent, enrollment, and service lifecycle.
- Browser UI, static assets, responsive layouts, accessibility, client-side state, API integration, loading/empty/error states, and browser compatibility.
- SDKs and examples in every supported language; integration manifests and contracts for ECS, WatchTower, and other connected DPN systems.
- Data schemas, migrations, persistence, runtime data handling, backup/recovery assumptions, and compatibility.
- Build scripts, developer tooling, CI/CD, security workflows, dependency automation, and release metadata.

Identify architectural coupling, circular imports, duplicated responsibilities, hidden side effects, oversized modules, inconsistent patterns, brittle assumptions, and single points of failure. Refactor toward clear boundaries and explicit contracts. Avoid introducing unnecessary frameworks, services, abstractions, or dependencies.

## 4. UI/UX quality and functional completeness

Exercise every screen, view, navigation path, dialog, form, action, and interactive control that exists. Confirm that each control performs its advertised operation and gives the user useful feedback.

Fix:
- Broken or dead buttons, links, menus, tabs, forms, filters, search, sorting, refresh, and navigation.
- Missing API wiring, incorrect payloads, stale state, race conditions, duplicate requests, and inconsistent error handling.
- Layout overflow, clipping, overlapping content, unreadable text, poor spacing, inconsistent components, and responsive failures.
- Incomplete loading, empty, success, warning, offline, permission-denied, and error states.
- Keyboard navigation, focus handling, semantic structure, accessible labels, contrast, and reduced-motion behavior.
- Visual inconsistencies between pages and repeated UI patterns that should share a component.

Keep the existing DPN visual identity unless there is a demonstrable usability issue. Do not perform a superficial redesign while leaving functionality broken. Build reusable UI patterns only where they reduce duplication and improve consistency. Validate at desktop and narrow/mobile viewport sizes.

## 5. Backend, API, and data correctness

Trace each UI and integration action through the backend to its final effect. Verify:
- Route methods, status codes, validation, serialization, pagination, filtering, and consistent response/error formats.
- Authentication and authorization on every sensitive endpoint; deny by default where appropriate.
- Correct tenant/repository/program scoping and protection against cross-resource access.
- Timeouts, retries, rate limits, cancellation, idempotency, concurrency, and external API failure behavior.
- Safe subprocess execution, path handling, file operations, and input validation.
- Database or file persistence consistency, transaction boundaries, migrations, corruption handling, and restart behavior.
- No secrets, tokens, private keys, sensitive payloads, or personal data in logs, errors, fixtures, screenshots, or committed configuration.

Preserve existing API and SDK compatibility unless a breaking change is essential. For any unavoidable breaking change, provide versioning or a migration path, update all first-party consumers, and document it prominently. Do not silently change persisted data formats.

## 6. Remove duplication and obsolete code safely

Find duplicate implementations, repeated constants, copy-pasted validation, redundant UI components, overlapping utilities, stale assets, abandoned experiments, unreachable branches, unused imports, dead code, obsolete scripts, and dependencies that no longer serve a supported feature.

For each proposed removal:
1. Search all references, imports, dynamic loads, workflow references, packaging manifests, docs, tests, and external contracts.
2. Confirm the code is genuinely unused or superseded.
3. Consolidate on one clearly owned implementation where appropriate.
4. Update every caller and add regression coverage.
5. Remove obsolete files only when safe; otherwise mark and document a deliberate deprecation path.

Do not delete code solely because a static tool reports it as unused. Preserve compatibility shims that are still required and explain their removal criteria. Remove duplicate dependencies and consolidate dependency declarations only after confirming platform/runtime requirements.

## 7. Codebase organization and maintainability

Improve directory and module organization based on actual responsibilities. Establish clear boundaries for:
- Application/core domain logic.
- API and transport layer.
- Integrations and external providers.
- Agent and Windows service runtime.
- Desktop and browser presentation.
- SDKs, schemas, and public contracts.
- Configuration and deployment.
- Tests, fixtures, test utilities, and developer tools.
- Documentation and operational runbooks.

Use consistent naming, typing, formatting, import direction, error patterns, logging, and dependency injection. Split modules that have multiple unrelated responsibilities; avoid creating tiny abstractions that make navigation harder. Remove circular dependencies and hidden global state where practical. Keep public interfaces stable and update import paths and packaging metadata whenever files move.

Add or improve a repository structure guide that explains what belongs where, key entry points, architectural boundaries, and how to add a feature without creating another duplicate implementation.

## 8. Security and supply-chain hardening

Review the complete attack surface, including UI-to-API boundaries, authentication, authorization, token storage, secrets, subprocesses, filesystem access, GitHub API access, service permissions, dependency installation, build pipelines, and artifact handling.

Specifically:
- Enforce least-privilege permissions and secure defaults.
- Validate and normalize untrusted input at trust boundaries.
- Protect credentials and disable unnecessary credential persistence.
- Prevent command injection, path traversal, SSRF, unsafe deserialization, XSS, CSRF, and insecure direct object references where relevant.
- Use secure cryptographic primitives and constant-time comparisons where appropriate.
- Avoid leaking sensitive information in exceptions, telemetry, logs, and UI.
- Review dependency advisories, pinning/ranges, provenance, license obligations, and SBOM generation.
- Keep workflow permissions explicit and third-party actions pinned according to repository policy.
- Never introduce a hardcoded secret, token, private endpoint, or credential.
- Add regression tests for security-sensitive behavior.

Do not downgrade or bypass security gates to obtain a passing build. Distinguish actionable findings from false positives with reproducible evidence.

## 9. Test strategy — prove the application works

Build a meaningful test pyramid. Add missing tests where coverage is insufficient.

**Unit tests:** domain logic, validators, configuration, serialization, security helpers, state transitions, and error handling.

**Integration tests:** API routes, persistence, identity, GitHub integration boundaries, agent/server communication, SDK contracts, manifests, and cross-module workflows.

**UI tests:** navigation, critical user journeys, forms, state transitions, error states, accessibility basics, and responsive layout checks using the existing supported tooling.

**End-to-end tests:** launch the application in a controlled environment and validate the highest-value user journeys from UI/API through backend and persistence.

**Platform tests:** validate Windows-specific paths, service scripts, desktop packaging, and platform-specific dependencies on Windows runners; validate Linux/server behavior on Linux runners. Do not claim a platform is tested if no suitable runner or environment was available.

At minimum, validate:
- Fresh install and dependency resolution.
- Configuration validation and missing/invalid configuration behavior.
- Server startup, readiness, health, graceful shutdown, and restart.
- Desktop startup and core navigation.
- Browser UI and responsive behavior.
- Agent enrollment, connection, disconnection, restart, and failure recovery.
- Authentication/authorization and denied-access paths.
- Core operational workflows and integrations.
- SDK examples and schema/manifest validation.
- Build/package scripts and service install/remove scripts where safely testable.
- Regression tests for every defect fixed.

Run formatting, linting, type checks where configured, unit tests, integration tests, UI tests, security scanners, dependency checks, schema validators, and packaging checks. Fix failures introduced by your changes. For pre-existing failures, investigate and fix them when in scope; otherwise document exact evidence, impact, and follow-up.

## 10. Documentation overhaul

Make documentation accurate, discoverable, and useful to developers and operators. Review and update:
- Main README: product purpose, supported capabilities/platforms, quick start, screenshots/architecture references where valid, and links to detailed docs.
- Architecture and system maps: components, data flows, trust boundaries, dependencies, and deployment modes.
- Development guide: prerequisites, setup, commands, environment variables, test workflow, debugging, and contribution flow.
- Project structure guide: directory ownership and module responsibilities.
- API/SDK/integration documentation: contracts, examples, version compatibility, errors, and authentication.
- Installation, upgrade, configuration, Windows service, agent enrollment, operations, backup/recovery, and troubleshooting guides.
- Security policy, threat assumptions, secrets handling, release and dependency policies.
- Changelog and release/version metadata when behavior changes.

Remove contradictory, duplicated, obsolete, or misleading documentation. Prefer one canonical document per topic and link to it from other pages. Never document an unverified feature as working. Use exact commands that were actually validated in the relevant environment.

## 11. Dependency, build, and repository hygiene

Audit `requirements.txt`, `requirements-dev.txt`, `pyproject.toml`, frontend/runtime dependencies, build tooling, and platform-specific packages. Remove unused dependencies only after reference and runtime analysis. Resolve incompatible or unnecessarily broad version constraints, update lock/manifest/SBOM artifacts if the repository uses them, and test supported Python/platform versions.

Check:
- Reproducible clean environment setup.
- Build scripts and packaging inputs.
- Missing or accidentally included files.
- Generated files and cache artifacts.
- Git ignore rules and line endings.
- License and third-party notices.
- Version consistency across manifests, docs, and release metadata.
- CI workflow duplication, unnecessary jobs, and incorrect triggers.

Do not commit generated runtime state, local databases, logs, secrets, caches, or build artifacts unless explicitly required by the project.

## 12. Continuous autonomous execution protocol

Work through the following phases in order, but do not stop between phases for user confirmation:

**Phase A — Discover:** inventory repository, establish baseline, map architecture and workflows.

**Phase B — Diagnose:** create a prioritized defect/duplication/security/documentation register with file references and severity.

**Phase C — Stabilize:** fix startup blockers, crashes, security defects, broken contracts, and critical user journeys first.

**Phase D — Refactor:** consolidate duplicate code, improve module boundaries, remove verified dead code, normalize patterns, and reorganize safely.

**Phase E — Complete UX:** repair every screen and interaction, improve responsive behavior and accessibility, and validate UI-to-backend wiring.

**Phase F — Test:** expand regression, integration, UI, end-to-end, and platform-specific coverage; run all relevant checks.

**Phase G — Document:** update canonical documentation, project structure, setup, operations, API/SDK, security, and troubleshooting references.

**Phase H — Final verification:** perform a clean install/build/test pass, inspect the final diff for accidental changes, verify no unfinished placeholders or misleading claims remain, and publish an evidence-based completion report.

Maintain a live checklist in the PR description or a dedicated progress document. Mark items complete only when implementation and verification evidence exist. If a test fails, inspect its logs, fix the root cause, and rerun it. Continue until all feasible work is complete; do not repeatedly ask the user to say “next.”

If the environment has execution/time limits, finish the highest-priority coherent slice, record exactly what remains and why, and leave the repository in a buildable state. Never imply the entire project is complete when it is not.

## 13. Non-negotiable safeguards

- Do not merge this PR or close it.
- Do not push directly to `main`.
- Do not force-push or rewrite shared history.
- Do not bypass required checks, branch protection, approvals, or security controls.
- Do not disable tests, lint rules, scanners, or workflows to hide failures.
- Do not remove user-facing features without proving they are obsolete and documenting the replacement.
- Do not change public contracts or persisted formats without compatibility/migration handling.
- Do not introduce secrets or weaken authentication/authorization.
- Do not fabricate test results, screenshots, coverage, or platform validation.
- Keep changes scoped to DPN Operational Control; do not make unrelated edits in connected repositories.

## 14. Definition of done

The overhaul is ready for human review only when:
- Every production subsystem and execution surface has been inspected.
- Critical and high-severity defects found in scope are fixed or explicitly blocked with evidence.
- Duplicate and obsolete code has been safely consolidated or removed.
- Architecture and folder responsibilities are clearer and documented.
- Critical UI workflows function and have regression coverage.
- Backend/API/data contracts are validated and secure.
- Relevant tests, lint, security, schema, and build checks pass, or remaining failures are precisely documented as environment/pre-existing blockers.
- Documentation matches actual behavior.
- No secrets, accidental generated files, unrelated changes, or misleading claims are present.
- The PR contains a concise summary, test evidence, remaining limitations, and a clear human-review checklist.

**Final response required from Copilot:** summarize what changed by subsystem; list deleted/consolidated files and why; enumerate commands actually run and exact results; list unresolved findings with severity and file references; identify any platform or integration paths not verifiable in the available environment; and state plainly whether the branch is ready for human testing/review. Do not merge.

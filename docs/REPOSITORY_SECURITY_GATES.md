# Repository Security Gates

DPN Operational Control uses layered repository gates so unsafe changes fail before they become a production release.

## Required automated checks

Every pull request to `main` should require these checks:

- `Verify (ubuntu-latest / Python 3.11)`
- `Verify (ubuntu-latest / Python 3.13)`
- `Verify (windows-latest / Python 3.11)`
- `Verify (windows-latest / Python 3.13)`
- `Source Security`
- `Dependency Audit`

The verification matrix compiles Python, runs correctness-focused Ruff rules, validates JavaScript syntax, treats Python deprecation warnings as failures, executes all Python tests, and executes the Node UI behavior suite.

The source-security gate rejects tracked runtime secrets/state, scans for high-confidence credential formats, blocks dangerous Python execution/deserialization patterns, and runs Bandit for high-severity findings. The dependency gate uses `pip-audit` and fails on known vulnerable dependency resolutions.

## Recommended main branch ruleset

Configure the GitHub `main` ruleset to require a pull request, at least one approval, code-owner review, conversation resolution, and all checks above. Disable force pushes and branch deletion. Dismiss stale approvals when the diff changes.

For emergency operations, use GitHub's explicit bypass/audit mechanism rather than weakening or deleting the ruleset.

## Gate expansion policy

The initial Ruff policy intentionally focuses on correctness-critical diagnostics so the existing v0.13.0 source can stay shippable while the codebase is cleaned incrementally. Expand lint/security rules in small reviewed steps and fix the existing findings in the same pull request that enables each new rule.

Do not suppress a security finding merely to make CI green. A suppression should document the exact false positive, scope it to the smallest possible line/file, and include a reviewer-approved rationale.

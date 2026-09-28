# Contributing to DPN Operational Control

This is a private DPN Technology repository. Changes should be small, reviewable, and tied to a concrete operational need.

## Development workflow

1. Create a branch from `main`.
2. Never commit runtime databases, generated credentials, private keys, enrollment tokens, `.env` files, or machine-specific configuration.
3. Keep API/security behavior backward-compatible unless the change is explicitly versioned.
4. Add or update tests for behavior changes.
5. Run the complete verification suite before opening a pull request.

```bash
python -m compileall -q app agent sdk desktop.py windows_service.py
node --check app/static/app.js
python -m pytest -q
node --test tests/ui_behavior.test.cjs
```

## Security-sensitive changes

Identity, signing, agent command execution, integration authentication, credential rotation, and Level 4 authorization changes require extra review. Do not weaken replay protection, target binding, token validation, MFA gates, or privileged-command controls for convenience.

## Dependency policy

Prefer mature dependencies with licenses suitable for commercial DPN use. Record new direct dependencies and their licenses in `THIRD_PARTY_LICENSES.md`.

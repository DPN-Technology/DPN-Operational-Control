# Validation — v0.13.0

Validated from the packaged source tree:

- Python syntax: PASS (`python -m compileall -q app agent desktop.py windows_service.py`)
- Python regression suite: PASS (`45 passed`)
- Front-end behavior suite: PASS (`7 passed` with `node --test tests/ui_behavior.test.cjs`)
- Native popup scan: PASS (custom DPN modal/confirm only; no `prompt`, `confirm`, or `alert` browser calls)
- Unified DPN Identity: PASS (RBAC persistence, disabled group isolation, MFA, forced password change, PKCE, refresh-token binding, scoped claims, introspection, and revocation)
- Agent runtime: PASS (signed command validation, Windows service state polling, critical spawn failures, durable completion journal, and loopback desktop binding)
- Operations/topology: PASS (project/service creation, dependency cycle rejection, asset blast radius, maintenance, service heartbeat decay, alert recovery, atomic command claim, and embedded-command failure status)
- Automation/Integration: PASS (workflow cancellation, timeout revocation, terminal approval guard, continuation warnings, stale telemetry checks, signed inbox/ack destination binding, and route validation)
- Readiness endpoint: PASS (database, control telemetry, agents, integrations, automation, and identity checks exposed to the UI)

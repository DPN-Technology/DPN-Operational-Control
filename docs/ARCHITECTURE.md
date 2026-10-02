# DPN Operational Control Architecture

## Control plane

`app/main.py` is the FastAPI control plane. It owns authenticated operator sessions, Unified DPN Identity endpoints, project/service/asset state, topology and health rollups, automation orchestration, integration delivery state, alerts/incidents, and WebSocket pulse delivery.

## Operator interface

`app/static/` contains the operator console delivered by the control plane. The current UI is intentionally framework-light: static HTML, CSS, and JavaScript communicate with the API and WebSocket endpoints.

## Machine agent

`agent/` contains the endpoint agent, Windows service wrapper, enrollment/runtime configuration example, and service installation scripts. Agent commands are signed, target-bound, expiring, claim-based, and completion-aware.

## Integration SDK

`sdk/` provides Python and TypeScript helpers for DPN applications that publish signed Integration Fabric events. `integrations/` contains first-party integration manifests.

## State and trust boundaries

- Local SQLite is the default engineering/runtime database.
- Production PostgreSQL remains an explicit migration target.
- Runtime credentials, databases, and the RS256 private key belong under deployment state, not Git.
- Operator sessions, machine agents, application integrations, and OAuth clients are separate trust identities.
- Privileged and critical machine actions are deliberately gated and disabled by default in example configuration.

## Deployment surfaces

- Server mode: `uvicorn app.main:app` or `run_windows.bat` / `run_linux.sh`
- Desktop mode: `desktop.py` / `start_desktop_windows.bat`
- Windows service: `windows_service.py` with the provided install/remove scripts
- Agent: `agent/dpn_agent.py` or the Windows agent service wrapper

See the build bible, administration guide, Zero Trust guide, Integration Fabric guide, and production security checklist in this directory for deeper operational guidance.


## DPN Control Contract

Operational Control is the authoritative control plane for the DPN software ecosystem. Managed DPN repositories declare their non-secret control-plane identity and capabilities in `.dpn/operational-control.json`, validated by `tools/validate_control_contract.py` against the versioned contract implemented in `app/control_contract.py` and documented by `schemas/dpn-operational-control.schema.json`.

The contract identifies the product, repository, security tier, runtime mode, allowed control capabilities, telemetry categories, release evidence requirements, and third-party license record. It never contains Integration Fabric secrets, GitHub credentials, signing keys, passwords, or tokens. Runtime identities, repository credentials, artifact-signing credentials, and privileged host credentials remain separate trust domains.

The contract grants no authority by itself. Operational Control still applies its existing identity, approval, Integration Fabric, agent, and command-policy checks before any action is accepted.

<!-- DPN-REPO-HERO:START -->
<p align="center"><img src=".github/readme-hero.svg" alt="DPN Operational Control" width="100%"></p>
<p align="center"><img alt="DPN Technology" src="https://img.shields.io/badge/DPN-Technology-111111?style=flat-square&logo=github"> <img alt="Development" src="https://img.shields.io/badge/Development-Active-FF273A?style=flat-square"> <img alt="Organization" src="https://img.shields.io/badge/Organization-DPN--Technology-FF273A?style=flat-square"></p>
<!-- DPN-REPO-HERO:END -->

<!-- DPN-LIVE-STATUS:START -->
<p align="center">
  <img alt="Latest release" src="https://img.shields.io/github/v/release/DPN-Technology/DPN-Operational-Control?display_name=tag&sort=semver&style=flat-square&label=release">
  <img alt="Last commit" src="https://img.shields.io/github/last-commit/DPN-Technology/DPN-Operational-Control?style=flat-square&label=last%20commit">
  <img alt="Open issues" src="https://img.shields.io/github/issues/DPN-Technology/DPN-Operational-Control?style=flat-square">
  <img alt="Repository size" src="https://img.shields.io/github/repo-size/DPN-Technology/DPN-Operational-Control?style=flat-square">
</p>
<!-- DPN-LIVE-STATUS:END -->

<!-- DPN-REPO-SHOWCASE:START -->
<p align="center"><img src=".github/repo-showcase.svg" alt="DPN Operational Control capabilities" width="100%"></p>
<p align="center"><a href="https://github.com/DPN-Technology/DPN-Operational-Control/releases"><strong>Releases</strong></a>&nbsp;•&nbsp;<a href="https://github.com/DPN-Technology/DPN-Operational-Control/issues"><strong>Issues</strong></a>&nbsp;•&nbsp;<a href="https://github.com/DPN-Technology/DPN-Operational-Control/pulls"><strong>Pull Requests</strong></a></p>
<!-- DPN-REPO-SHOWCASE:END -->

<!-- DPN-REPO-DETAILS:START -->

## Product Architecture

```mermaid
flowchart LR
  O[Operator Console] --> API[FastAPI Control Plane]
  API --> ID[Unified DPN Identity]
  API --> OPS[Projects / Services / Assets]
  API --> IF[Integration Fabric]
  API --> AU[Automation Fabric]
  AG[Endpoint Agents] --> API
  SDK[Python / TypeScript SDKs] --> IF
  API --> DB[(SQLite Runtime / Audit)]
```

## Feature Matrix

| Area | What this repository covers |
| --- | --- |
| **Operations** | Projects, services, assets, topology, incidents and readiness |
| **Identity** | Sessions, MFA, OAuth/OIDC, PKCE, device and client flows |
| **Integration Fabric** | Signed events, routing, acknowledgements and health |
| **Automation** | Workflow snapshots, approvals, gates and failure policies |

## Visual Evidence

<table>
<tr>
<td align="center"><img src=".github/repo-showcase.svg" alt="Repository architecture visual" width="100%"><br><sub>Repository architecture visual</sub></td>
<td align="center"><img src=".github/readme-hero.svg" alt="DPN Operational Control hero" width="100%"><br><sub>DPN Operational Control hero</sub></td>
</tr>
</table>

> Visuals above are repository-native assets or verified project captures already committed within the DPN organization. No synthetic runtime screenshot is presented as a real capture.

## Install & Run

| | |
| --- | --- |
| **Primary target** | Windows / Python |
| **Fast path** | Use `start_desktop_windows.bat` for desktop mode or run the FastAPI control server with uvicorn. |
| **Setup reference** | [Open setup documentation](docs/ARCHITECTURE.md) |

## Security, Architecture & Release

| Resource | Purpose |
| --- | --- |
| [Security policy](SECURITY.md) | Vulnerability reporting, protected-data guidance and security expectations |
| [Architecture](docs/ARCHITECTURE.md) | Detailed system boundaries and engineering model |
| [GitHub Releases](https://github.com/DPN-Technology/DPN-Operational-Control/releases) | Published versions and downloadable release artifacts |

> **Repository presentation rule:** status, release and security claims in this README should stay tied to repository evidence. Visual polish must not imply a capability is production-ready when the underlying project documentation says otherwise.

<!-- DPN-REPO-DETAILS:END -->

<!-- DPN-ECOSYSTEM:START -->

## DPN Ecosystem

**Category:** Control & Infrastructure

[**DPN Executive Control System**](https://github.com/DPN-Technology/DPN-Executive-Control-System) · [**DPN Watch Tower**](https://github.com/DPN-Technology/DPN-Watch-Tower) · [**DPN Network Mapper**](https://github.com/DPN-Technology/DPN-Network-Mapper)

<details>
<summary><strong>Explore the broader DPN Technology platform</strong></summary>

| Control & Infrastructure | Business Operations | Development & AI | Simulation & Interactive |
| --- | --- | --- | --- |
| [DPN Operational Control](https://github.com/DPN-Technology/DPN-Operational-Control) | [DPN One](https://github.com/DPN-Technology/DPN-One) | [DPN AI](https://github.com/DPN-Technology/DPN-AI) | [DPN War Simulator](https://github.com/DPN-Technology/DPN-War-Simulator) |
| [DPN Executive Control System](https://github.com/DPN-Technology/DPN-Executive-Control-System) | [DPN Human Resources](https://github.com/DPN-Technology/DPN-Human-Resources-Software) | [Death the Developer](https://github.com/DPN-Technology/DPN-Death-the-Developer) | [Tool & Die Simulator](https://github.com/DPN-Technology/DPN-Tool-Die-Simulator) |
| [DPN WatchTower](https://github.com/DPN-Technology/DPN-Watch-Tower) | [DPN Workforce](https://github.com/DPN-Technology/DPN-Workforce-Time-Management-System) | [DPN Website](https://github.com/DPN-Technology/DPN-Website) | [MemeSpace](https://github.com/DPN-Technology/MemeSpace) |
| [DPN Network Mapper](https://github.com/DPN-Technology/DPN-Network-Mapper) | [DPN Service Desk](https://github.com/DPN-Technology/DPN-Service-Desk) | [DPN FiveM Resources](https://github.com/DPN-Technology/DPN-QB-FiveM-Scripts) | [DPN Aqua Labs](https://github.com/DPN-Technology/DPN-Aqua-Labs-Point-of-Sale-System) |

</details>

<!-- DPN-ECOSYSTEM:END -->

# DPN Operational Control v0.13.0 - Advanced Control Fabric

v0.13.0 turns the Control Server into a more complete operational fabric: authenticated operators, enrolled agents, live topology, signed integrations, durable delivery acknowledgements, workflow automation, and readiness reporting share one control plane.


## Repository status

**Current source release:** `0.13.0`  
**Repository posture:** private DPN Technology source repository  
**Verified before repository import:** 47 Python tests passed, 7 Node UI behavior tests passed, Python compile checks passed, and `app/static/app.js` passed `node --check`.

The repository intentionally excludes deployment state and generated credentials. Large editable/binary documentation artifacts from the source archive are represented by searchable Markdown in the repository; release archives remain the place for those original binary document formats. The operator UI uses the repository-native SVG DPN mark so the source tree stays lightweight and diff-friendly. CI verifies the control plane and UI behavior on Windows and Linux, Dependabot watches Python/GitHub Actions dependencies, and a scheduled dependency audit checks known Python vulnerabilities.

## Repository layout

```text
app/                 FastAPI control plane + operator web UI
agent/               Endpoint agent + Windows agent service tooling
config/              Safe example configuration only
integrations/         First-party integration manifests
sdk/                  Python + TypeScript integration SDKs
tests/                API, identity, automation, agent, health, and UI tests
docs/                 Architecture, administration, security, and build guidance
.github/              CI, dependency audit, ownership, PR, and issue templates
runtime_data/         Deployment state location (ignored except README)
```

## What's working in this build

- FastAPI control server with a dark operator console and WebSocket pulse stream
- SQLite local runtime with additive startup migrations and automatic local secret generation
- Unified DPN Identity: session RBAC, MFA, forced password change, OAuth/OIDC authorization code + PKCE, refresh tokens, device authorization, client credentials, JWKS, introspection, and revocation
- Agent lifecycle: enrollment, nonce replay protection, signed command polling, atomic claims, idempotent completion, durable completion journal, Windows service controls, telemetry, event ingestion, and critical-action failure reporting
- Operations workspace: project/service/asset editing, service dependencies with cycle rejection, maintenance windows, topology blast radius, service heartbeat decay, project health rollups, alert rules, incident command, and evidence/task tracking
- Integration Fabric: HMAC-signed events, domain-separated inbox and acknowledgement signatures, destination-bound durable deliveries, local consumption, route health, latency rollups, heartbeat decay, and credential rotation
- Linked program health: one-click program linking, signed heartbeat contract, live ONLINE / DEGRADED / OFFLINE topology nodes, heartbeat age, route/event counts, and expandable full telemetry for ECS, AI, WatchTower, DTD, Aqua, Workforce, and future programs
- Automation Fabric: workflow snapshots, command gates, approvals, failure policies, cancellation semantics, health freshness checks, and completed-run warnings
- Operations readiness view with database, control telemetry, agent, integration, automation, and identity checks

## Unified DPN Identity additions

- RS256 token signing with a locally generated RSA signing key
- DPN Identity JWKS and OpenID-style discovery endpoints
- Authorization Code + PKCE flow for first-party DPN applications
- Rotating refresh tokens
- Confidential client-credentials flow
- Public-device authorization flow
- Confidential-client token introspection and refresh-token revocation
- DPN identity scope catalog
- In-app Identity Provider / Token Authority dashboard
- Device-code approval inside the DPN UI with no browser prompt/confirm dependency

## Quick start

Create a virtual environment, install `requirements.txt`, and start the API with `uvicorn app.main:app --host 127.0.0.1 --port 8844`. On Windows, `start_desktop_windows.bat` starts desktop mode and `run_windows.bat` starts server mode. The first boot creates a local `runtime_data` directory, generates cryptographic keys, and seeds the control catalog without pretending remote systems are online.

Run the full verification suite with:

```bash
python -m pytest -q
node --test tests/ui_behavior.test.cjs
```

The signed Integration SDK examples are in `sdk/`. Integration event senders can publish with the legacy event signature; inbox and acknowledgement calls use their own operation-separated signature and are bound to the destination identity.

## Production note

This is an engineering release. Before exposing Unified DPN Identity to the network, validate TLS, a stable HTTPS issuer hostname, Windows service packaging, signing-key protection/rotation, executable signing, PostgreSQL migration, and OIDC interoperability on the actual DPN Control Server.

## Runtime data and secrets

Runtime credentials, the SQLite database, and the RS256 signing key are generated under `runtime_data` on first start and should remain outside source control. Use `config/control_config.example.json` as the configuration reference. Rotate integration and agent credentials from the Identity / Integration panels before connecting another DPN system.

## v0.13.0 highlights

- Durable signed Integration Fabric inbox and acknowledgement delivery flow
- Atomic agent command claims and idempotent terminal completion
- Honest service/project lifecycle: unlinked registrations, heartbeat freshness, offline decay, and rollups
- Workflow failure warnings retained in completed results and cancellation limited to unclaimed commands
- Readiness checks surfaced in the operator console
- New project/service creation APIs with validation and dependency cycle protection
- Expanded agent Windows command error handling and UI failure reporting

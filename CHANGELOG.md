# DPN Operational Control — Change Log

## v0.13.0 — Advanced Control Fabric + Linked Program Health
- added a normalized `/api/v1/programs/health` contract for every DPN application identity
- added freshness-derived ONLINE / DEGRADED / OFFLINE state, heartbeat age, route/event counts, and persisted telemetry details
- added the operator-friendly `POST /api/v1/programs/link` flow with a signed heartbeat contract and one-time credential display
- added live linked-program health cards, expandable full telemetry, and node status readouts directly to NEXUS topology
- exposed topology and Integration Bus health reads to authenticated operators without requiring administrative integration clearance

- added destination-bound, durable Integration Fabric deliveries with domain-separated inbox and acknowledgement signatures
- added atomic agent command claiming, idempotent terminal completion, and critical command spawn failure reporting
- added project/service creation APIs, input validation, dependency cycle rejection, service heartbeat freshness, offline decay, and project rollups
- made alert rules resolve acknowledged metric alerts without duplicate rows
- made workflow continuation failures visible as warnings in completed run results; cancellation leaves already-running commands untouched
- added operations readiness API and operator-console readiness panel
- added identity token-use claims and scope-limited access/ID claims
- expanded UI behavior coverage and API regression tests to 45 passing Python tests plus 7 Node UI tests

## v0.12.0 — Topology Workspace / Unified DPN Identity Continuation
- converted topology from mostly visual presentation into a usable operations workspace
- added direct in-topology editing for projects, services, and hosts
- added asset patch API for host record editing
- added service dependency create/delete APIs and topology mapper actions
- added operator topology notes that write into project event streams
- improved topology overview with command-center actions and richer metrics
- expanded event rendering to include commands and maintenance activity
- retained Unified DPN Identity provider groundwork added in v0.11.0

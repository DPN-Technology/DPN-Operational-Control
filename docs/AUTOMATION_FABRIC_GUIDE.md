# DPN Automation & Workflow Fabric Guide - v0.10.0

## Purpose

The Automation Fabric converts operational conditions into controlled response pipelines. It is intentionally layered on top of DPN Identity, Command Authority, Incident Command, Operational Agents, and the Integration Fabric instead of creating a second privileged execution path.

## Execution lifecycle

`TRIGGER -> CORRELATE -> CONTEXT -> IMPACT -> ACTION -> APPROVAL -> VERIFY -> AUDIT`

Every run has a persistent `RUN-*` identifier. Every step records state, output, timestamps, and errors. Workflow events are mirrored into the global operations event stream.

## Trigger types

v0.10.0 supports manual runs and alert-triggered automatic workflows. Alert filters can match severity and source prefixes. Future releases can add schedule, deployment, maintenance, webhook, and condition triggers without changing the run model.

## Step types in v0.10.0

- `SNAPSHOT` - capture run context and target asset state.
- `BLAST_RADIUS` - calculate service/project dependency impact.
- `QUEUE_COMMAND` - request a DPN command through the existing command authority.
- `WAIT_APPROVAL` - pause for independent human approval.
- `INCIDENT_NOTE` - write an audited note into the linked War Room incident.
- `VERIFY_HEALTH` - verify asset health before completing the workflow.
- `EVENT` - record a structured orchestration event.

## Security rules

Automation does not lower clearance requirements. A workflow-created privileged command is still subject to Command Authority. The workflow starter cannot approve their own workflow gate. Privileged command execution remains disabled globally by default.

## Seeded workflows

### WF-CRITICAL-RESPONSE
Automatically starts for CRITICAL and EMERGENCY alerts. It captures context, calculates blast radius, collects diagnostics when an asset is known, annotates the incident, and verifies target health.

### WF-HOST-RECOVERY
Manual Level 3 workflow. It captures the target, calculates impact, collects diagnostics, waits for independent workflow approval, requests a service restart through Command Authority, then verifies health. With privileged execution locked, the run correctly surfaces as BLOCKED instead of bypassing policy.

### WF-INTEGRATION-FAILURE
Automatically starts for alerts sourced from `INT-*` identities. It correlates the integration failure and records an audited recovery trail.

### WF-CHANGE-VALIDATION
Manual workflow that captures target state, performs a safe health check, and verifies the asset is healthy after planned work.

## API surface

- `GET /api/v1/workflows`
- `PATCH /api/v1/workflows/{workflow_id}`
- `POST /api/v1/workflows/{workflow_id}/run`
- `GET /api/v1/workflow-runs`
- `GET /api/v1/workflow-runs/{run_id}`
- `POST /api/v1/workflow-runs/{run_id}/approve`
- `POST /api/v1/workflow-runs/{run_id}/cancel`

## Next engineering targets

v0.8.x should add a visual workflow builder, schedules, reusable variables, branching/conditions, retry/backoff policies, change/deployment triggers, AI-assisted recommendations, and durable queue execution suitable for PostgreSQL/Redis-backed production orchestration.

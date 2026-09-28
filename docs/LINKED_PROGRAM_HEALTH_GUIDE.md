# Linked Program Health

The NEXUS topology now has one health contract for every DPN program. Link a program from the `LINKED PROGRAM FABRIC` panel or call:

```http
POST /api/v1/programs/link
```

The request uses the existing `IntegrationCreate` shape:

```json
{
  "integration_id": "INT-ECS",
  "project_id": "DPN-PROJ-0002",
  "name": "DPN ECS",
  "kind": "INFRASTRUCTURE",
  "version": "3.4.1",
  "endpoint": "https://ecs.internal",
  "capabilities": ["telemetry", "assets", "events"]
}
```

The response returns a protected credential and the heartbeat contract. The program sends a signed `HEARTBEAT` event to `/api/v1/integration-bus/events` at least every 30 seconds:

```json
{
  "event_type": "HEARTBEAT",
  "topic": "integration.heartbeat",
  "severity": "INFO",
  "status": "ONLINE",
  "health": 96,
  "version": "3.4.1",
  "payload": {
    "telemetry": {
      "cpu": 22.4,
      "memory": 48.1,
      "disk": 31.0,
      "latency_ms": 18,
      "uptime_seconds": 86400,
      "requests_per_second": 12.5,
      "error_rate": 0.01,
      "queue_depth": 2
    }
  }
}
```

The topology projection is available to any authenticated operator:

```http
GET /api/v1/programs/health
```

Freshness is deterministic: a program becomes `DEGRADED` after 30 seconds without a signed heartbeat and `OFFLINE` after 90 seconds. The response includes the normalized status, health score, heartbeat age, route/event counts, version, capabilities, last event, and the complete telemetry object. The existing Python and TypeScript SDKs wrap telemetry under `payload.telemetry` automatically when `heartbeat()` is used.

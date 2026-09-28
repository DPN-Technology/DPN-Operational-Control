# DPN Integration Fabric Guide - v0.10.0

## Purpose

The Integration Fabric is the application-to-application communications layer for the DPN ecosystem. It lets DPN products report health, events and operational context to DPN Operational Control using a common authenticated protocol.

## Security envelope

For each POST to `/api/v1/integration-bus/events`, send:

- `X-DPN-Integration-ID`
- `X-DPN-Timestamp`
- `X-DPN-Nonce`
- `X-DPN-Signature`

The signature is HMAC-SHA256 over:

`integration_id | timestamp | nonce | sha256(request_body)`

## Recommended heartbeat

Send every 15-25 seconds. The Control Server begins degrading an integration after roughly 30 seconds without signed traffic and marks it offline after roughly 90 seconds.

Example event body:

```json
{
  "event_type": "HEARTBEAT",
  "severity": "INFO",
  "topic": "integration.heartbeat",
  "latency_ms": 8,
  "payload": {"region": "DPN-LAN"},
  "health": 100,
  "status": "ONLINE",
  "version": "3.5.0"
}
```

## Recommended topic families

- `integration.heartbeat`
- `infrastructure.telemetry`
- `operations.alerts`
- `observability.anomalies`
- `development.activity`
- `development.deployments`
- `retail.operations`
- `workforce.operations`
- `operations.context`
- `operations.insight`

## Integration credential rotation

Rotate from the Integration Fabric UI or API. Updating one identity does not invalidate other application identities. After rotation, update the product's protected secret store before restarting its sender.

## SDKs

- Python: `sdk/dpn_integration.py`
- TypeScript: `sdk/dpn_integration.ts`

## Current limitation

v0.10.0 provides the standard protocol and connection framework. The separate DPN applications still need their sender/adapters added to their own repositories before those products become genuinely live integrations.

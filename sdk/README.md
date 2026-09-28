# DPN Integration SDK - v0.13.0

The DPN Integration SDK connects DPN applications to Operational Control using signed Integration Fabric heartbeats, events, inbox delivery claims, and acknowledgements.

Included SDKs:

- `dpn_integration.py`
- `dpn_integration.ts`
- `integration_manifest.schema.json`
- `example_watchtower.py`

Use an integration-specific credential stored in the application protected secret store. Do not hard-code credentials into repositories. `event()` and `heartbeat()` use the backwards-compatible event signature. `inbox()` and `acknowledge()` use the domain-separated `inbox` and `ack` signatures, respectively.

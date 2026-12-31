# Architecture Decision Record

**Repository:** DPN-Technology/DPN-Operational-Control
**Last updated:** 2026-12-31

## ADR-001: SQLite remains the local control-plane persistence boundary

- **Status:** Accepted
- **Context:** The application is packaged as a local Windows desktop/server and embedded Linux service with a single-node control database.
- **Decision:** Preserve SQLite with WAL and foreign-key enforcement as the runtime store.
- **Consequences:** The implementation remains simple and deployable for a local control plane. PostgreSQL migration readiness remains a future deployment capability and is not represented as verified production support.

## ADR-002: Security policies accept explicit booleans or normalized strings

- **Status:** Accepted
- **Context:** The browser UI and API clients can represent policy booleans differently.
- **Decision:** Accept Python `bool` values and the exact strings `true` or `false`; reject all other values.
- **Consequences:** Ambiguous coercion is eliminated and API/UI behavior is deterministic.

## ADR-003: Runtime release metadata uses `app.main.VERSION`

- **Status:** Accepted
- **Context:** Hardcoded historical release values caused setup and identity metadata to disagree with the runtime package.
- **Decision:** Live API metadata and fresh database catalog values use the canonical `VERSION` constant.
- **Consequences:** Historical migration documents may retain their original versioned names, but live surfaces stay synchronized.

## ADR-004: External DPN integrations use explicit signed contracts and local adapters

- **Status:** Accepted
- **Context:** Other DPN products may not expose compatible APIs or be available in this environment.
- **Decision:** Keep integration identities, manifests, SDK contracts, event delivery, and diagnostics in the Control Server; do not claim a live connection without a real exchange.
- **Consequences:** Future products can integrate through stable boundaries while unavailable services remain legitimately unverified.

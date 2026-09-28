# DPN Operational Control — Control Server Build Bible v0.11.0

> Searchable repository edition generated from the original v0.11.0 DOCX supplied with the v0.13.0 package. The original DOCX/PDF remain part of the supplied release archive; this repository keeps the searchable Markdown edition to avoid committing large binary documentation artifacts.

DPN OPERATIONAL CONTROL

v0.11.0 - Unified DPN Identity Provider & Enterprise Access Control

CONTROL SERVER BUILD BIBLE

Develop. Pioneer. Navigate.

Purpose

v0.11.0 begins the transition of Unified DPN Identity from an internal account directory into the shared authentication and token authority for the DPN ecosystem. The Control Server remains the operational authority while Identity becomes the common trust root for operators, applications, devices, and service-to-service access.

Release posture
- Engineering release for controlled internal testing.
- RS256 signing authority and JWKS are functional.
- Authorization Code + PKCE, refresh-token rotation, client credentials, and device authorization are implemented as first-party DPN flows.
- Passkey/WebAuthn support remains groundwork and must not be represented as production-ready.
- TLS, hostname, Windows deployment, signing-key protection, and external interoperability require Control Server validation.
## 1. Identity Authority Architecture
Target architecture: one DPN identity, many DPN applications.
### Trust chain
- Level 1-4 clearance remains first-class.
- Group-based role inheritance remains supported.
- Application clients have independent scopes and secrets.
- Identity access tokens and ID tokens are signed with a dedicated RSA key.
- JWKS exposes the public signing key so DPN applications can verify tokens without sharing the private key.
## 2. OAuth / OpenID Connect Core
### Token claims
- iss - DPN Identity issuer
- sub - operator or client identity
- aud - target DPN application
- roles and groups
- clearance level
- permissions
- scope
- iat / nbf / exp
- jti
- nonce on OpenID flows when supplied
## 3. Identity Provider Endpoints
These endpoints are designed for DPN-controlled applications first. External interoperability must be tested before describing the service as a standards-certified provider.
## 4. Identity Control Surface
- New Identity Provider / Token Authority panel inside Unified DPN Identity.
- Displays issuer, RSA signing algorithm/key ID, scope catalog, active refresh tokens, pending device authorizations, and passkey groundwork state.
- View OIDC discovery and JWKS without leaving the application.
- Approve device authorization codes through a DPN-native editor instead of browser prompts.
- Scope cards make high-risk permissions visible to Level 4 administrators.
- Existing user, role, group, session, client, MFA, and agent identity administration remains intact.
### DPN SSO destination
The intended user journey is: sign into Unified DPN Identity once, receive signed tokens scoped for the target DPN application, and move among ECS, WatchTower, DTD, DPN AI, Aqua Labs, Workforce, and Operational Control without creating separate identities in each product.
## 5. Security Model & Required Hardening
- Protect the RSA private signing key using Windows DPAPI, certificate store, HSM, or another OS-backed secret facility before production.
- Expose the Identity Provider only through TLS.
- Use a stable HTTPS issuer hostname before connecting multiple DPN applications.
- Keep confidential-client secrets out of source control.
- Rotate client secrets and signing keys with an overlap period.
- Require MFA for Level 3/4 identity administration.
- Keep authorization codes short-lived and single-use.
- Keep refresh tokens hashed at rest and rotate them at each use.
- Do not enable broad operations.write or commands.request scopes by default.
- Audit token/client/device authorization events and feed significant failures into Zero Trust posture.
## 6. Integration Plan for DPN Products
### Rollout sequence
- 1. Stabilize issuer hostname + TLS.
- 2. Validate token verification in one pilot application.
- 3. Add logout/session-revocation propagation.
- 4. Migrate remaining DPN applications one at a time.
- 5. Introduce conditional access and device trust.
- 6. Implement WebAuthn/passkeys and key rotation.
- 7. Remove legacy per-application passwords after migration is verified.
## 7. v0.12+ Roadmap
- True browser authorization/consent surface for Authorization Code + PKCE.
- HTTP-only SSO session cookies for browser redirects.
- Passkeys / WebAuthn registration and authentication.
- Conditional access based on clearance, device trust, network zone, application risk, and command sensitivity.
- Token/session revocation propagation to all DPN applications.
- Signing-key rotation and multiple active JWKS keys.
- Fine-grained claims transformation per application.
- Administrative access reviews and entitlement certification.
- Break-glass identities with heavily audited emergency use.
- OIDC conformance/interoperability testing.
v0.11.0 establishes the core trust and token primitives. The next phase should turn them into a polished first-party SSO ceremony and then migrate each DPN product onto Unified DPN Identity.

## Tables from the source document

### Table 1

| Layer | Responsibility |
| --- | --- |
| Unified DPN Identity | Operators, groups, roles, clearance, MFA, application identities, scopes, tokens, devices. |
| DPN Operational Control | NEXUS, War Room, automation, command authority, administration, audit. |
| DPN Applications | ECS, WatchTower, DTD, DPN AI, Aqua Labs, Workforce consume DPN-issued identity tokens. |
| Agents / Devices | Use their own enrollment/agent identity system; device authorization is available for interactive DPN endpoints. |

### Table 2

| Capability | v0.11.0 state |
| --- | --- |
| OpenID discovery | Functional internal discovery document |
| JWKS | Functional RSA public key document |
| Authorization Code | Functional first-party API flow |
| PKCE S256 | Enforced when a challenge is supplied |
| Refresh tokens | Functional with rotation |
| Client Credentials | Functional for confidential clients only |
| Device Authorization | Functional first-party flow |
| Token Introspection | Confidential clients only |
| Token Revocation | Refresh-token revocation |
| Passkeys / WebAuthn | Database and UI groundwork only |

### Table 3

| Endpoint | Purpose |
| --- | --- |
| /identity/.well-known/openid-configuration | DPN Identity discovery |
| /identity/jwks | Public token-verification keys |
| POST /api/v1/oauth/authorize | Issue short-lived authorization code to an authenticated operator |
| POST /api/v1/oauth/token | Authorization-code, refresh-token, and confidential client-credentials exchange |
| POST /api/v1/oauth/device/code | Start public-device authorization |
| POST /api/v1/oauth/device/approve | Authenticated operator approves a device code |
| POST /api/v1/oauth/device/token | Approved device retrieves tokens |
| POST /api/v1/oauth/introspect | Confidential-client token inspection |
| POST /api/v1/oauth/revoke | Refresh-token revocation |
| GET /api/v1/identity/authority | Identity Provider posture, scopes, signing key ID, token/device counts |

### Table 4

| Product | Identity integration target |
| --- | --- |
| DPN ECS | OIDC operator SSO + confidential service client |
| DPN WatchTower | OIDC operator SSO + alert/event service client |
| Death the Developer | OIDC operator SSO + development/repository scopes |
| DPN AI | OIDC operator SSO + operations context scopes |
| DPN Aqua Labs | OIDC operator SSO + retail/store operations scopes |
| DPN Workforce | OIDC operator SSO + workforce scopes with stricter claims filtering |

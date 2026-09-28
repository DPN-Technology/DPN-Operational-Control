# Unified DPN Identity System Guide - v0.10.0

## Mission

Unified DPN Identity is intended to become the common identity and authorization authority used by DPN Operational Control, DPN ECS, WatchTower, DTD, DPN AI, Aqua Labs, Workforce, and future DPN applications.

v0.10.0 establishes the directory and security foundation. Standards-complete OAuth 2.0 / OpenID Connect federation is planned, not yet claimed.

## Identity objects

### Human principals

Each operator has a stable `principal_id` plus editable directory attributes:

- Display name
- Username
- Email
- Title
- Department
- Status
- Direct roles
- Group membership
- MFA state
- Login/session history

Level 4 administrators can edit identities, reset temporary passwords, reset MFA for another account, and revoke active sessions.

### Roles and clearance

DPN keeps four clearance tiers:

- Level 1 - Green / Observer
- Level 2 - Yellow / Analyst
- Level 3 - Red / Operations Administrator
- Level 4 - Purple / Executive Controller

Roles carry permission lists. Roles can be assigned directly to a principal or inherited through a group.

### Groups

Identity groups provide organizational authorization. Default groups include:

- DPN Executive Command
- DPN Operations
- DPN Engineering

A group can carry roles and contain multiple principals. Effective permissions combine direct roles and group roles.

### Application identities

DPN applications now have identity-client records with:

- Client ID
- Application name
- Project binding
- Client type
- Status
- Scopes
- Redirect URI registry
- Secret version
- Derived client secret rotation

Default client identities are seeded for ECS, WatchTower, DTD, Aqua Labs, Workforce, and DPN AI.

These records are the foundation for future DPN-wide SSO and service-to-service identity federation.

## MFA administrative gate

The default configuration is:

`mfa_required_clearance = 3`

This means Level 3 and Level 4 protected administrative writes require the current operator session to be backed by an MFA-enabled identity.

The first Level 4 user can bootstrap locally, sign in, and enroll TOTP. Until MFA is enrolled, high-clearance changes are rejected.

## Sessions

Active DPN sessions are visible in Unified Identity. Administrators can revoke a specific session or revoke all sessions for another identity. Disabled identities automatically lose active sessions.

## Future federation roadmap

A production Unified DPN Identity provider should add:

1. Standards-complete OAuth 2.0 authorization endpoint.
2. OpenID Connect discovery and ID tokens.
3. PKCE for desktop/browser clients.
4. Asymmetric signing keys and JWKS publication.
5. Audience/issuer validation.
6. Refresh token rotation and revocation.
7. Device trust and conditional access.
8. App consent and delegated scopes.
9. Federation connectors where appropriate.
10. Central password/passkey policy and recovery administration.

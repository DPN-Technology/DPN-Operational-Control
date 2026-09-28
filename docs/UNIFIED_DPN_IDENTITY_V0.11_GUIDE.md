# Unified DPN Identity v0.11.0

## Purpose
Unified DPN Identity is becoming the shared authentication and token authority for the DPN ecosystem. v0.11.0 introduces signed first-party OAuth/OIDC primitives for controlled internal testing.

## Implemented
- RSA 3072-bit signing key generated locally on first run.
- RS256 access and ID tokens.
- JWKS public key document.
- OpenID-style discovery document.
- Authorization Code flow with PKCE S256 support.
- Refresh tokens with rotation.
- Confidential client credentials flow.
- Public-device authorization flow.
- Confidential-client token introspection.
- Refresh-token revocation.
- DPN scope catalog and identity authority dashboard.

## Not yet production-complete
- Browser redirect/consent ceremony with HttpOnly SSO cookies.
- WebAuthn/passkeys.
- OIDC conformance testing.
- TLS/production issuer hostname.
- Signing-key protection using Windows certificate store/DPAPI/HSM.
- Signing-key rotation and multiple active JWKS keys.
- Conditional access and device-risk enforcement.

## Recommended rollout
1. Configure a stable HTTPS issuer hostname.
2. Validate one pilot application (recommended: DPN ECS or WatchTower).
3. Verify token audience, issuer, scope and signature in the pilot.
4. Add logout/revocation propagation.
5. Migrate additional DPN applications one at a time.
6. Retire application-local passwords only after SSO is proven stable.

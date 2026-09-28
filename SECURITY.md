# DPN Operational Control v0.13.0 - Security Notes

v0.13.0 treats the Control Server as a security boundary for operator sessions, machine agents, integrations, and workflow commands.

- RS256 uses a locally generated 3072-bit RSA key; keep the private key in the protected runtime directory.
- Public clients cannot use client-credentials grants.
- Token introspection requires a confidential client and rejects ID tokens.
- Authorization codes are short-lived and single-use.
- PKCE S256 is supported and verified when supplied.
- Refresh tokens are stored hashed and rotate on use.
- Client, agent, and integration secrets remain independently rotatable.
- Integration events use HMAC signatures, a two-minute timestamp window, replay-protected nonces, and operation-separated inbox/ack domains.
- Administrative Identity changes continue to use Level 4 + configured MFA gates.
- Agent commands require target binding, expiry, HMAC signatures, atomic claims, and idempotent terminal completion.
- The signing private key is filesystem-backed; protect it with Windows DPAPI/certificate-store/HSM integration before production.
- Do not expose the provider without TLS and a stable HTTPS issuer.
- Runtime credentials and databases are deployment state and should never be committed or copied from an example archive.

## Reporting a vulnerability

Because this repository is private, report suspected vulnerabilities through the repository's private security/advisory channel or directly to the DPN Technology repository owner. Do not place credentials, exploit details, signing material, or production infrastructure information in a normal issue.

## Repository secret policy

`runtime_data/`, private keys, local databases, enrollment credentials, integration secrets, OAuth client secrets, and deployment `.env` files are intentionally excluded from source control. Example files must contain placeholders only.

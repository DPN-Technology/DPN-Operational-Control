# DPN Zero Trust Guide - v0.10.0

## Live posture model

The Zero Trust screen is no longer a static checklist. Operational Control calculates a security posture score using current identity and agent state.

Current posture signals include:

- MFA adoption across active users
- Legacy shared agent-key state
- Stale enrolled agents
- Recent denied/failed security events
- Identity boundary state
- Signed command pipeline state
- Privileged execution state

## Editable Level 4 policy

The current editable policy set includes:

- Session lifetime in hours
- Clearance level at which MFA is required for protected writes
- Trusted-device window for future conditional access
- Legacy shared agent key enable/disable
- Privileged command execution enable/disable
- Automation engine enable/disable

Policy changes are security-audited.

## Recommended commissioning order

1. Create/verify Level 4 executive identities.
2. Enroll TOTP MFA.
3. Create Operations and Engineering identities.
4. Move identities into groups and validate effective roles.
5. Enroll every Operational Agent with a unique agent identity.
6. Rotate agent credentials during commissioning.
7. Disable the legacy shared agent key.
8. Keep privileged command execution locked until Windows validation is complete.
9. Add TLS and network controls before remote access.

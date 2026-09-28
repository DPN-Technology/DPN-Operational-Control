# DPN Operational Control v0.10.0 - Production Security Checklist

- [ ] Initial Level 4 account created locally on the Control Server.
- [ ] TOTP MFA enabled for every Level 3 and Level 4 human operator.
- [ ] Recovery codes stored offline in an approved secure location.
- [ ] Dedicated named accounts created; shared operator accounts avoided.
- [ ] Legacy shared agent key disabled after migration.
- [ ] Every endpoint enrolled with a unique agent identity.
- [ ] Control Server data directory protected with Windows ACLs.
- [ ] BitLocker/full-disk encryption enabled on the Control Server.
- [ ] TLS termination configured before LAN/routed access.
- [ ] Firewall restricts Operational Control ports to management networks.
- [ ] PostgreSQL migration tested with backup/restore validation before cutover.
- [ ] Windows executables code-signed before broad deployment.
- [ ] Privileged command execution remains disabled until lab validation completes.
- [ ] Dual-approval process tested with separate Level 4 identities.
- [ ] Security audit retention and export process defined.
- [ ] Disaster recovery procedure documented and tested.

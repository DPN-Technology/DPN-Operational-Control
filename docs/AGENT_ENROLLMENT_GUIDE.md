# DPN Operational Agent v0.10.0 - Enrollment Guide

1. Open **DPN Identity** on the Control Server.
2. In **Zero Trust Agent Fabric**, enter the intended asset ID, for example `DPN-118`.
3. Create the 30-minute one-time enrollment token.
4. Copy `agent/agent_config.example.json` to `agent/agent_config.json` on the endpoint.
5. Set `server`, `asset_id`, and `enrollment_token`.
6. Keep `allow_privileged_commands` and `allow_critical_commands` set to `false` during initial validation.
7. Start the agent manually or install the Windows service.
8. On first connection, the agent exchanges the token for a unique agent ID/key and removes the enrollment token from its config.
9. Confirm the endpoint appears in **Infrastructure** and the agent identity appears in **DPN Identity**.
10. After all legacy agents have migrated, set `legacy_agent_key_enabled` to `false` in the Control Server runtime configuration.

If rotating an agent credential, update the endpoint with the newly returned key before the old version is no longer accepted.

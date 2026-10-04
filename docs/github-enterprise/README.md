# DPN GitHub Enterprise Internal Governance Inventory

This directory contains the internal repository classification used to activate and audit DPN GitHub Enterprise policy.

## Classification

**DPN clearance: L3 RED**

Do not mirror private repository identities into the public `DPN-Technology/.github` repository.

## Files

- `repositories.yml` — full repository inventory and Enterprise custom-property values.

## Public/private split

The public DPN `.github` control plane contains:
- policy definitions;
- public-safe aggregate counts;
- public repository classifications;
- reusable workflows and documentation.

This private directory contains:
- private repository identities;
- complete custom-property assignment source;
- internal governance mapping.

Changes to repository governance tier, criticality, clearance, or security tier should be reviewed as material governance changes.

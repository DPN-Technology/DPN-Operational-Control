# DPN GitHub Enterprise Enforcement Matrix

**Classification:** L3 RED  
**Enterprise:** DPN Enterprise  
**Organization:** DPN-Technology  
**Estate:** 20 governed repositories

This matrix is the private operational view of the Enterprise governance rollout. The public `.github` control plane exposes aggregate posture only.

## Promotion model

```text
DEFINED → AUDIT → REMEDIATION → ENFORCE PR → ENFORCED → RULESET ACTIVE
```

A repository does not become **ENFORCED** merely because a workflow file exists. Its enforcement PR must pass the shared Enterprise gate plus the repository's own applicable CI/security gates.

## Critical // E2

| Repository | Rollout PR | Current phase | Target |
| --- | ---: | --- | --- |
| `.github` control plane | DPN-Technology/.github#6 | **Enforced** | E2 / control plane |
| DPN Operational Control | #24 | Enforce PR | E2 |
| DPN Executive Control System | #18 | Enforce PR | E2 |
| DPN WatchTower | #14 | Enforce PR | E2 |
| DPN AI | #148 | **Enforced** | E2 |
| DPN One | #23 | Enforce PR | E2 |
| DPN Human Resources Software | #17 | Enforce PR | E2 |
| DPN Workforce Time Management System | #11 | Enforce PR | E2 |

Critical enforcement requires security policy, CODEOWNERS, PR evidence, third-party dependency/license evidence, explicit Actions permissions and immutable external Action references.

## Elevated // E1

| Repository | Rollout PR | Current phase | Target |
| --- | ---: | --- | --- |
| DPN Network Mapper | #13 | Enforce PR | E1 |
| DPN OS | #4 | Enforce PR | E1 |
| DPN Service Desk | #15 | Enforce PR | E1 |
| DPN Aqua Labs POS | #41 | Enforce PR | E1 |
| DPN Death the Developer | #3 | Enforce PR | E1 |

Elevated enforcement uses the same source/supply-chain requirements as Critical, with less restrictive review/bypass policy at the Enterprise ruleset layer.

## Standard // E0

| Repository | Rollout PR | Current phase | Target |
| --- | ---: | --- | --- |
| DPN Website | #4 | Enforce PR | E0 |
| DPN Technology GitHub Command Center | #2 | Enforce PR | E0 |
| DPN QB FiveM Scripts | #120 | Enforce PR | E0 |
| DPN Tool & Die Simulator | #4 | Enforce PR | E0 |
| DPN War Simulator | #20 | Enforce PR | E0 |
| MemeSpace | #5 | Enforce PR | E0 |
| DreamBound Adventures | #21 | Enforce PR | E0 |

Standard enforcement requires security policy, PR evidence, explicit workflow permissions, immutable external Action references and sensitive-file protection. CODEOWNERS/dependency records are optional unless repository-specific policy makes them required.

## Enterprise activation boundary

Repository enforcement PRs can be prepared and merged from source control. The following still require Enterprise-owner settings:

- create/apply custom repository properties;
- attach E0/E1/E2/E3 Enterprise rulesets;
- configure bypass actors;
- configure Enterprise Actions execution policy;
- configure PAT/App policy;
- apply GitHub security configurations where licensed.

## Operational objective

The next promotion is:

1. let all enforcement PR checks execute;
2. fix real failures;
3. merge only fully green PRs;
4. update this matrix from `enforce-pr` to `enforced`;
5. activate the matching Enterprise rulesets;
6. mark `ruleset-active` only after effective GitHub settings are verified.

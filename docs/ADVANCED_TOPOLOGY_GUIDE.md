# DPN Advanced Topology Command Interface - v0.10.0

## Purpose
The NEXUS topology is an operational workspace. Selecting a DPN system loads a project-specific aggregate containing services, hosts, dependencies, alerts, incidents, Integration Fabric state, automation workflows, event history, command history, maintenance state, and blast-radius data.

## Operating model
1. Select a DPN system node in Global NEXUS.
2. Choose a visual layer: Health, Dependencies, Traffic, or Automation.
3. Select a service satellite or choose Hosts from the command deck.
4. Use the contextual entity dock to inspect or act on the selected service/host.
5. Use command-deck tabs to correlate alerts, dependencies, workflows, events, and recent commands without leaving the topology.
6. Use quick actions only against enrolled Operational Agent hosts.

## Topology quick actions
- Run Health Sweep: queues HEALTH_CHECK to all enrolled hosts in the selected project.
- Collect Diagnostics: queues COLLECT_DIAGNOSTICS to all enrolled hosts in the selected project.
- Calculate Blast Radius: queries dependency impact for the selected/enrolled host.
- 30M Maintenance: creates a 30-minute maintenance window for the selected/enrolled host.
- Post-Change Validation: starts WF-CHANGE-VALIDATION.
- Controlled Recovery: starts WF-HOST-RECOVERY and remains subject to workflow approval and Command Authority.
- Enter War Room: opens the selected project's active incident if one exists.

## Security
The topology does not bypass DPN Identity or Command Authority. Privileged commands still require clearance, independent approval, signatures, expiration, and the global privileged execution gate.

## Unenrolled hosts
A service may reference a host that has not yet enrolled a DPN Operational Agent. Such hosts remain visible for architecture context but are explicitly marked UNENROLLED and cannot receive commands.

## Maximize mode
Use MAXIMIZE on the topology mode bar to promote the NEXUS panel into a full operational workspace. Press Escape or RESTORE to return to the standard dashboard.

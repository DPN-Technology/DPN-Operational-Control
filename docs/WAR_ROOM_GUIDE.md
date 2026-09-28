# DPN War Room Guide - v0.10.0

## Purpose

War Room is the DPN incident-command workspace. It is designed to centralize technical impact, human response, evidence, operational actions, and decision history during a live incident.

## Incident command profile

Editable incident fields include:

- Status
- Severity
- Priority
- Incident commander
- Owner team
- Summary
- Impact
- Root cause
- Resolution

Every command-profile update adds an auditable timeline event.

## Response tasks

Operators can create incident tasks, assign them to DPN principal IDs, set priority, and move tasks through:

- OPEN
- IN_PROGRESS
- DONE
- CANCELLED

## Responders

A War Room can maintain a response team with roles such as:

- Incident Commander
- Operations
- Engineering
- Security
- Communications

Responder changes are written to the incident timeline.

## Evidence

Evidence records can capture:

- Notes
- Logs
- Diagnostics
- Command IDs
- Screenshots or file references
- External references

The current build stores evidence metadata and source references. Future releases can add managed artifact upload/storage.

## Operational actions

The War Room can queue safe actions against enrolled affected hosts:

- Collect diagnostics
- Health sweep

It can also launch Controlled Host Recovery through the Automation Fabric. That path still respects DPN clearance, approval gates, signed commands, and privileged-execution locks.

## Blast radius

War Room uses the service dependency graph to calculate affected services, projects, and hosts. v0.10.0 also performs project-name fallback correlation when the original alert does not contain an enrolled asset ID.

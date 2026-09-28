# DPN Operational Control Administration Guide - v0.10.0

v0.10.0 begins moving routine configuration into the application so administrators do not need to directly edit SQLite rows or source files.

## Editable project registry

Administrators can change project name, version, environment, status, and description. Project IDs remain stable identifiers.

## Editable service registry

Administrators can change service name, host mapping, status, and health data. Service IDs remain stable identifiers.

## Notification routes

Notification routes can be enabled/disabled and their minimum severity can be changed. Webhook routes can update their URL configuration.

## Alert rules

Alert rule thresholds and severity can be edited, and rules can be enabled/disabled.

## Identity administration

Unified DPN Identity provides its own richer administration surface for users, roles, groups, sessions, MFA, application identities, agent enrollment, and audit history.

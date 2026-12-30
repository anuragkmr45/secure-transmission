# Alertmanager Templates for HexDNS

This directory contains service-local Alertmanager templates used for HexDNS alert routing.

- `alertmanager.yml` defines local routing by severity to local webhook endpoints.
- The configuration is intentionally environment-minimal and does not include production identity,
  high-availability, TLS, authentication, or retention policy.

Use this file as a local template during deployment hardening.

For production integrations:

- keep severity and alert-name labels in place;
- replace or extend `routes` and `receivers` with your ticketing/email/pager service;
- wire durable receiver credentials and retry/DLQ policy outside this template;
- add retention/archival outside this file according to your monitoring platform;
- run a full incident-channel test per severity before release.

The `M4` objective currently treats this as an open channel-policy integration task until
operator-approved receiver and escalation policy are implemented.

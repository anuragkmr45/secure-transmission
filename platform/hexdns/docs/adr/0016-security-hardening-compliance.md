# ADR 0016: Security Hardening And Compliance Foundation

## Status

Accepted for Slice 18.

## Context

HexDNS Airgap now manages workflows, agents, backups, observability, HA topology, TSIG transfer, and deployment planning. Before enterprise identity integration, the local control plane still needs stronger production defaults for passwords, sessions, API tokens, audit integrity, secret scanning, backup encryption policy, and compliance reporting.

## Decision

- Local password policy is configurable and defaults to 14 characters with upper/lower/digit/symbol/username checks in `warn` mode for lab compatibility.
- Failed-login lockout is enforced after a configurable threshold.
- Sessions have configurable TTLs and can be listed/revoked by security administrators.
- API tokens receive default/max TTL policy, prefix-only listing, rotation, revocation, last-used reporting, and an expiration report.
- Break-glass access is disabled by default, local-only when enabled, time-limited, and audited.
- New audit events include SHA-256 hash-chain metadata. Legacy events remain readable and are reported as unverifiable when they predate the chain.
- Secret scanning is local and air-gap-safe. It targets high-confidence secret material in repo, generated bundles, support bundles, and logs.
- Backup encryption is exposed as policy and compliance status in this slice. Full encrypted archive implementation is deferred.
- Compliance APIs summarize password/session/token posture, audit integrity, backup encryption, TSIG custody, desired-state signing, node certificates, support redaction, and known gaps.

## Consequences

The control plane gains tamper evidence, better local-auth controls, and operator-facing compliance evidence without adding SaaS, cloud services, telemetry, or external identity dependencies.

## Known Limitations

- Password history is recorded but not fully enforced across all stores.
- Audit hash-chain is local tamper evidence, not WORM storage or external notarization.
- Backup encryption policy is reported, but archive encryption remains future work.
- Break-glass production ceremony, dual control, and post-incident review requirements remain product decisions.
- LDAP/AD/OIDC and hardware-backed key custody are deferred.

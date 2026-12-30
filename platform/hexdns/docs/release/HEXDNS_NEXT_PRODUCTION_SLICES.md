# HexDNS Next Production Slices

Date: 2026-07-08 IST

## Slice 1: Production Installer And Upgrade Execution

Goal: turn dry-run/planning installer artifacts into a guarded production-capable flow.

Acceptance:

- Idempotent install, upgrade, rollback, and uninstall paths.
- Offline bundle checksum/signature verification before execution.
- Preflight blocks unsupported host state.
- Evidence from a clean VM run, an upgrade run, a failed-preflight run, and rollback.

## Slice 2: Production Reload And Apply Certification

Goal: prove config apply/reload against real service controllers.

Acceptance:

- systemd/container reload adapters tested on supported OS targets.
- DNS config validation blocks bad config before reload.
- Rollback restores previous known-good state.
- Runbook documents exact operator intervention points.

## Slice 3: Restore Execution And Custody

Goal: make restore operationally credible.

Acceptance:

- Encrypted backup restore execution is enabled only behind explicit production guardrails.
- Key custody ceremony is documented and tested.
- Restore drill proves RTO/RPO targets in Docker and VM environments.
- Failed restore leaves system in a known safe state.

## Slice 4: Enterprise Identity And MFA

Goal: move identity from foundation to live enterprise integration.

Acceptance:

- LDAP bind/search and OIDC auth-code flow work in a lab IdP.
- MFA policy enforcement and recovery path are implemented.
- Role mapping is auditable and tested.
- Browser E2E logs in as all supported roles through real backend accounts.

## Slice 5: DNSSEC Production Path

Goal: prove DNSSEC signing and rollover operations.

Acceptance:

- PowerDNS-backed signing flow.
- Trust anchor publication/validation.
- KSK/ZSK rollover drill.
- Failure and rollback documentation.

## Slice 6: Secure DNS Runtime

Goal: prove live DoT/DoH service behavior.

Acceptance:

- Internal CA cert lifecycle and renewal path.
- Live DoT and DoH probes through lab and VM targets.
- Explicit DoQ support decision.
- Client validation and downgrade/failure tests.

## Slice 7: Production HA Operations

Goal: convert HA lab proof into production operations.

Acceptance:

- Multi-site topology execution or explicit operator-driven apply artifacts.
- Failover/failback drill with measured outage.
- TSIG rotation drill.
- Replication lag and serial convergence monitoring.

## Slice 8: Security GA Attestation

Goal: produce release-grade security evidence.

Acceptance:

- SBOM generation, vulnerability scan, and license review.
- External audit anchor or WORM evidence option.
- Secret custody policy and operational checklist.
- Threat model and risk register sign-off.

## Slice 9: Scale, Soak, And Chaos

Goal: establish production operating limits.

Acceptance:

- Load and soak tests for Manager API, frontend API paths, DNS provider operations, and HA replication.
- Failure injection for DB outage, DNS engine outage, partition, clock skew, and disk pressure.
- Published capacity envelope and SLO/SLA assumptions.

## Slice 10: HexDNS Rename

Goal: complete the product rename safely.

Acceptance:

- External UI/docs say HexDNS.
- `HEXDNS_*` env vars exist with documented precedence and compatibility aliases.
- Bundle/image/local artifact naming strategy is implemented.
- Full validation passes after rename.

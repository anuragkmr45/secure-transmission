# ADR 0014: HA Security and Operations Hardening

## Status

Accepted for Slice 16.

## Context

Slice 15 proved TSIG-protected AXFR in the HA lab, but production readiness still needs key custody, replication SLO visibility, honest IXFR proof status, and safe HA install/upgrade planning.

## Decision

- Add a Manager `secrets` package using AES-256-GCM for local encryption-at-rest foundations.
- Keep secrets encryption disabled by default for lab compatibility.
- Support explicit `file-key` mode and opt-in `dev-auto` mode. Production key generation is not automatic.
- Store TSIG encryption/custody metadata with each key and expose custody status without returning raw secrets.
- Add TSIG deprecate/revoke endpoints so staged rollover can be modeled without automatic DNS reloads.
- Add replication SLO fields to replication checks and expose history/SLO APIs.
- Add an IXFR smoke that reports either `IXFR_PROVEN` or `IXFR_NOT_PROVEN_DOCUMENTED`; it must not fake IXFR by relying on AXFR.
- Add dry-run HA installer, upgrade, and rollback planning scripts using topology examples.

## Consequences

- TSIG secrets can be encrypted at rest when configured, but existing unencrypted keys are not silently migrated.
- Backups and support bundles continue to treat TSIG material as sensitive. Support bundles must never include raw TSIG secrets.
- Real DNS reload remains agent-controlled and disabled by default.
- HA installer/upgrade scripts are planning foundations only; they do not perform production mutation.

## Limitations

- No KMS/HSM integration exists yet.
- Encrypted TSIG backup/restore depends on preserving the configured key file and key ID.
- IXFR may remain unproven in the current lab if the PowerDNS image/config does not return clear IXFR proof.
- Multi-node upgrade execution remains future work.

# HexDNS Security GA Gap Register

Date: 2026-07-08 IST

| ID | Severity | Area | Gap | Required GA evidence |
|---|---:|---|---|---|
| SEC-GA-001 | High | Identity | LDAP/OIDC/MFA are disabled/foundation. | Live LDAP/OIDC/MFA tests, role mapping, recovery, lockout, audit events. |
| SEC-GA-002 | High | Restore/key custody | Restore execution and encrypted restore custody are not production-certified. | Restore drill with encrypted backup, key ceremony, escrow, rotation, failed-restore handling. |
| SEC-GA-003 | High | TSIG custody | TSIG custody is file/dev oriented. | Rotation ceremony, custody ownership, storage policy, break-glass and revocation evidence. |
| SEC-GA-004 | High | Production apply/reload | Service reload/apply is not certified on production hosts. | Validated systemd/container reload adapters, rollback, bad-config rejection. |
| SEC-GA-005 | High | DNSSEC | Signing and rollover are not production-ready. | Live signing, KSK/ZSK rollover, trust anchor publication, validation and failure drills. |
| SEC-GA-006 | High | Secure DNS | Live DoT/DoH runtime proof is incomplete; DoQ unsupported. | Live listener probes, certificate lifecycle, client validation, DoQ decision. |
| SEC-GA-007 | High | Installer | Production installer execution is dry-run/planning oriented. | Production install/upgrade/rollback evidence with offline verification. |
| SEC-GA-008 | Medium | Audit anchoring | Anchoring is local/offline foundation. | WORM/external notarization option and independent verifier tooling. |
| SEC-GA-009 | Medium | Idempotency | T0367 proves narrow principal-scoped approval/rejection conflict suppression; full retained replay is not implemented or proven across mutations. | Canonical request identity, retained response replay, expiry, endpoint-wide conflict semantics, concurrency/restart/timeout-after-commit tests. |
| SEC-GA-010 | Medium | Secret governance | Repo and bundle scans pass, but production custody process is incomplete. | Secret inventory, ownership, rotation, storage, recovery, and incident process. |
| SEC-GA-011 | Medium | SBOM/vulnerabilities | GA SBOM and vulnerability attestation are incomplete. | Generated SBOM, vulnerability scan, license review, release sign-off. |
| SEC-GA-012 | Medium | Observability/security ops | Retention and alert routing are local/foundation. | Retention policy, offline alert routing, escalation runbook, audit evidence. |
| SEC-GA-013 | Medium | Scale/chaos | No production scale or failure-injection evidence. | Load, soak, partition, outage, and recovery tests with published limits. |
| SEC-GA-014 | High | Agent identity/anti-replay | B0013 corrects bounded trust-key, freshness/scope, CSR-binding, certificate validation/storage and overlap defects in source, but production mTLS/signing/expiry remain optional and monotonic replay/fencing plus supervised rotation are absent. | Live mandatory-mTLS profile; signed generation/epoch/lease/fence restart tests; PostgreSQL migration; TLS reconnect/response-loss; atomic credential-set activation; renewal, revocation, cleanup, custody and CA-rollover evidence. |

## Closure Rule

A gap can be closed only with executable evidence, not documentation alone. Each closure should include code/config changes, a repeatable command or runbook, captured output, and an updated release note stating whether the feature remains UAT-only or can move toward production pilot.

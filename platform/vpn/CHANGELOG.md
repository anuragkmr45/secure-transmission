# Changelog

## 1.0.0 - 2026-07-13

Initial executable Secure Transmission control-plane release.

### Added

- Authenticated administration portal and versioned Fastify REST API.
- PostgreSQL registries for applications, identities, devices, policies, changes, sessions, service tokens, signed artifacts, and audit events.
- Default-deny application policy evaluation with device certificate validity/revocation, posture, source-zone, identity/device groups, MFA strength, lifecycle, explicit deny, and bounded session TTL checks.
- Named administrator authentication with memory-hard password storage, encrypted/replay-protected TOTP, server-side sessions, CSRF/origin checks, RBAC, lockout, and rate limiting.
- Scoped, finite-lifetime gateway service tokens and replay-resistant Ed25519 configuration bundles with signed generations, bounded application windows, pinned key IDs, revision metadata, and disable tombstones.
- Keyed, append-only audit chain with verification endpoint/CLI.
- Security epochs that invalidate stale concurrent logins after credential, MFA, role, or status changes.
- Repeatable-snapshot policy decisions with the exact identity, device, application, and policy versions recorded in the audit chain.
- Finite-window, base-version-bound change execution tied to immutable external approval IDs and evidence digests; application and policy mutation plus approval consumption are atomic.
- Liveness, readiness, metrics, structured logs, migrations, and one-time bootstrap tooling.
- Static administration portal covering registry, policy, changes, artifacts, and audit workflows.
- Non-root Docker images, two API instances behind an HTTPS NGINX edge, PostgreSQL, file-mounted secrets, health checks, resource limits, and private networks.
- Offline image/release bundle, SBOM, checksums/signing, preflight, deployment, smoke, backup/restore, rollback, and redacted support tooling.
- Signed exact-file release allowlists, digest-bound build bases and loaded-image IDs, machine-validated site approval workbooks, canonical release activation, fail-closed post-start cleanup, and exact-migration-set rollback gates.
- Journaled, crash-recoverable release activation with immutable per-version environment snapshots, separately staged upgrade candidates, and canonical active-release/lock binding for every mutating operator command.
- Signed, encrypted backup recovery with exact backup/release binding, a durable private recovery gate, token-scoped validation, crash-consistent edge retirement, and exact-command restore/rollback resume workflows.
- Sanitized invalid-JSON handling, recovery-aware boot gating, runtime secret readability probes, and persistent state/output path protections that prevent writes inside signed release trees.
- Implemented-scope addendum, measurable acceptance gates, and forward deployment engineer troubleshooting manual.

### Security boundary

This release governs the software control plane. Campus DNS, CA/HSM/revocation, local identity/RADIUS, VPN/ZTNA/PQC tunnel, application proxy data plane, firewall/routing enforcement, SIEM/WORM archive, enterprise backup custody, and physical HA remain selected and commissioned site controls. Campus production acceptance requires their end-to-end tests and direct-IP denial.

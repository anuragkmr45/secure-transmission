# Decisions Needed

This file tracks requirements or implementation choices that are not fully specified in the current docs. Do not hide these decisions in code.

## Product and Deployment

- Supported Linux distributions and versions for v1.
- Whether production packaging should prioritize systemd packages, containers, or both in the first supported release.
- Whether the PowerDNS PostgreSQL backend should use a separate database, a separate schema in the control database, or a customer-selectable topology.
- Exact production support stance for single-node lab mode.
- Required backup storage targets for MVP.
- Backup encryption policy, key custody, and whether unencrypted backups are allowed in production. Slice 10 marks backup artifacts as `not_encrypted` and documents this limitation.
- Production restore execution policy, including supported restore scopes, pre-restore backup requirements, confirmation wording, downtime expectations, and DR drill acceptance criteria. Slice 10 supports restore planning but keeps restore execution disabled by default.
- Support bundle retention policy and whether sanitized bundles may include full audit event payloads or only summaries.
- Observability retention policy: local process metrics reset on restart in Slice 12; long-term Prometheus retention, storage sizing, and archival requirements are not finalized.
- Alert delivery policy: Slice 12 provides Prometheus rules and Manager active-alert evaluation, but Alertmanager routing, email/SMS/webhook targets, and air-gapped notification channels remain undecided.
- Production dashboard ownership: Grafana dashboards are importable JSON assets, but whether Grafana is bundled, optional, or customer-provided remains undecided.
- Production log retention and rotation policy for Manager, Agent, PowerDNS, Unbound, and dnsdist.
- Whether metrics endpoints must require auth by default in production, or may be exposed only to a local scrape network.
- Production HA topology policy: number of authoritative secondaries, resolver/edge nodes per site, and what qualifies as production-ready redundancy beyond Slice 14 warnings.
- Whether topology apply should ever be enabled in production by default, or only through an explicit change workflow.
- Final policy for BGP anycast, VRRP/keepalived, or customer-managed traffic steering. Slice 14 only models failover and provides lab dnsdist backend failover.

## Security

- MVP authentication source: local users only, LDAP/AD, OIDC, or staged rollout.
- Password hashing/KDF policy for local users. Slice 5 uses bcrypt as the current local-auth default until a final KDF policy is approved.
- Final production password/session/token policy. Slice 18 defaults to 14-character local password policy in `warn` mode, failed-login lockout after 5 attempts, 8-hour sessions, 90-day API tokens, and 365-day max token TTL; enterprise final values and enforcement rollout remain open.
- Password history enforcement and password maximum-age behavior. Slice 18 records password history metadata but does not yet enforce historical hash reuse across all stores.
- Whether API tokens may be scoped by permissions only, roles only, or both. Slice 5 implements permission scopes and owner role inheritance.
- Management PKI model: customer CA only, product-generated CA, or both. Slice 9 supports `disabled`, explicit `dev-local-ca`, and an external-CA loading placeholder; production CA custody remains undecided.
- mTLS certificate lifetime and rotation policy. Slice 9 defaults node cert TTL to 2160 hours and renew-before to 336 hours, but final policy and alert thresholds are not approved.
- Node credential lifetime and rotation policy. Current Manager defaults bearer node credentials to `HEXDNS_NODE_CREDENTIAL_TTL_HOURS=2160` and supports bearer-authenticated rotation with `HEXDNS_NODE_CREDENTIAL_ROTATION_OVERLAP_MINUTES=15`; the Agent schedules state-owned or protected local file-custody bearer credential rotation from persisted expiry metadata. Broad external secret-store plugin custody and final production bearer-versus-mTLS policy remain open.
- Enrollment-token default lifetime and maximum allowed lifetime.
- Whether node enrollment should require an approval workflow or dual-control in production.
- Desired-state signing policy and key custody model. Slice 9 uses optional Ed25519 desired-state signing and explicit dev key auto-create; production HSM/offline key custody is undecided.
- Production service-control mode for agents: systemd, containers, or both. Slice 9 keeps reload disabled by default and records skipped reload status in lab/dev.
- Production service command allowlist and ownership. Slice 13 adds a no-op default and command/systemd/container foundations, but final allowed reload/status/validate commands, privileges, and timeout policy require approval.
- Production DNS probe source of truth. Slice 13 supports local probe files; whether probes should be generated from Manager desired state, node role policy, or operator-authored files remains open.
- Production auto-rollback policy after service reload or DNS probe failure. Slice 13 keeps auto rollback disabled by default and supports rollback only when explicitly enabled.
- Whether production agents must require signed desired state for every poll or can run in an observation-only compatibility mode during rollout.
- Whether Manager should accept bearer node credentials when mTLS client cert auth is enabled in production.
- Production policy for auto-rollback after post-apply health gate failure when live service reloads are enabled.
- TSIG secret encryption-at-rest and custody model. Slice 16 adds disabled/file-key/dev-auto AES-256-GCM foundations and custody status, but final KMS/HSM, key escrow, backup/restore, and production key rotation ceremony remain undecided.
- TSIG rotation and dual-key rollover policy for active AXFR/IXFR transfers. Slice 16 provides staged rotation plans plus deprecate/revoke lifecycle APIs, but does not automatically roll transfer keys across nodes.
- Idempotency key retention period and replay behavior. Slice 2 requires the header and writes it to audit events, but does not cache responses.
- Audit retention and export requirements.
- Audit hash-chain anchoring policy. Slice 18 adds per-event hash-chain metadata and verification/export APIs, but external notarization, WORM storage, and long-term audit retention remain undecided.
- Break-glass production ceremony and approval requirements. Slice 18 keeps break-glass disabled by default and local-only when enabled; final dual-control and post-incident review requirements remain open.
- Backup encryption key custody and restore key recovery policy. Slice 19 can encrypt backup archives with AES-256-GCM using file-key or explicit dev-auto key custody, but production escrow, rotation, offline recovery, and lost-key handling remain undecided.
- Enterprise identity rollout policy. Slice 19 adds disabled-by-default LDAP/AD/OIDC provider foundations and group mapping validation, but production bind method, TLS requirements, service account custody, group precedence, and local-admin fallback rules remain undecided.
- MFA policy and enrollment method. Slice 19 exposes disabled-by-default TOTP/WebAuthn-ready policy placeholders and compliance warnings, but enrollment, recovery codes, hardware-key support, and break-glass MFA bypass policy remain future decisions.
- External audit anchoring policy. Slice 19 writes local-file audit anchors for JSONL export hashes. WORM storage, offline notarization ceremony, removable-media custody, and retention schedule remain undecided.

## DNS Behavior

- Exact default TTL minimum and maximum policy.
- Exact default resolver policy for unknown public names in production strict air-gap mode: REFUSED, NXDOMAIN policy response, or forward to customer internal mirror resolver. Slice 4 lab uses REFUSED and proves no public recursive answer for `example.com`.
- Whether `.lan` and other private TLD warnings are MVP or later.
- PowerDNS management strategy: Slice 4 proves explicit PowerDNS HTTP provider apply against the lab. Slice 6/7 adds workflow execution and record rollback guards, but production rollout policy still needs operational review before enabling automated data-plane changes.
- Change workflow execution policy: Slice 7 requires `HEXDNS_ENABLE_WORKFLOW_DNS_EXECUTION=true`, supports sequential multi-item execution, blocks stale diffs by default, and records partial success. Final production policy for non-transactional multi-provider operations is still needed.
- Low-risk auto-approval policy: Slice 6 defaults `HEXDNS_AUTO_APPROVE_LOW_RISK=false`; final approval thresholds and per-zone exceptions are not decided.
- Approval count policy: Slice 7 defaults to low/medium/high = 1 approval and critical = 2 distinct principal approvals. Final enterprise quorum policy, per-zone overrides, and break-glass behavior are still needed.
- API-token ownership in approvals: Slice 7 treats an API token owner as the approval principal where available, preventing token-owner self-approval. Final semantics for LDAP/AD/OIDC service accounts and delegated tokens are still needed.
- Production scheduler topology: B0015 provides a disabled-by-default Manager worker with PostgreSQL `SKIP LOCKED` claims, expiring tokens, per-zone order, bounded retry and dead-letter/restart reconciliation. Production replica count, claim-heartbeat/maximum-operation relationship, dead-letter operator workflow, alerting and SLOs still need final policy and acceptance.
- Rollback policy for zone-level operations: Slice 7 executes record-level rollback only. Zone create/delete rollback remains unsupported until product policy approves destructive namespace rollback behavior.
- Idempotency replay retention: Slice 7 prevents duplicate execute/rollback applies through idempotency-key conflicts, but does not store full replay responses.
- DNSSEC production signing policy, private-key custody, rollover execution, and recovery procedures. Slice 20 adds disabled-by-default planning/status/trust-anchor foundations and honest PowerDNS support detection, but production signing and key custody are not finalized.
- Secure DNS transport production policy: Slice 21 adds disabled-by-default DoT/DoH planning/rendering and DoQ unsupported status. Final listener ports, client-auth policy, certificate rotation, live reload sequencing, and QUIC/DoQ runtime support remain undecided.
- Production AXFR/IXFR proof requirements for hidden-primary to secondary authoritative servers. Slice 15 HA lab proves AXFR through PowerDNS with TSIG metadata. Slice 16 adds an IXFR honesty smoke and replication SLO tracking, but notify timing policy and required production IXFR acceptance evidence remain undecided.
- Whether resolver failover should prefer site-local degraded paths, cross-site authoritative paths, or operator-defined policy in each site.

## Release Engineering

- Offline bundle signing format and key custody model.
- SBOM format requirement: SPDX, CycloneDX, or both.
- Internal registry layout for air-gapped container images, if containers are supported.
- Versioning scheme for Manager API, Agent, schema migrations, and data-plane config versions.
- Production dev-bundle-to-installer transition: package format, image mirroring method, installer privilege model, and artifact signature verification UX.
- Production offline bundle signing authority, private-key custody, release signing ceremony, and public-key distribution model. Slice 11 supports checksum-only default and explicit dev Ed25519 signing.
- Supported OS/package matrix for RPM/DEB mirroring and installer preflight gates.
- Production uninstall policy and whether uninstall scripts may remove service data, audit records, backups, and node credentials.
- Final HA installer topology, upgrade order, and rollback ownership for multi-node deployments. Slice 16 adds dry-run HA install/upgrade/rollback planners, but actual production multi-node orchestration remains undecided.
- Install-time acceptance gate policy: whether failed/warning Slice 12 acceptance checks should block production install, upgrade, or release promotion.
- Production HA deployment plan approval policy: Slice 17 requires validation, acceptance gates, and explicit production topology apply configuration, but final sign-off authority, dual-control requirements, stale-plan expiry, and break-glass process remain undecided.
- Production remote orchestration policy: Slice 17 deliberately stops at validation, simulation, and dry-run runbooks. Whether HexDNS should ever execute remote package/service actions across HA nodes remains undecided.
- Post-RC compatibility policy after `0.22.0-rc1`: decide whether additive-only API changes are acceptable during UAT or whether every response-field change requires a new RC tag.

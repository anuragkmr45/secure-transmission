# HexDNS Airgap Implementation Tasks

## Current Slice: HA and Multi-Site DNS Topology

Status: Slice 14 implementation in progress.

- [x] Preserve generated frontend and read only its mock contracts.
- [x] Create implementation context, task list, and first ADR.
- [x] Create Manager API repository structure.
- [x] Create Agent repository structure.
- [x] Create lab deployment skeleton.
- [x] Add initial Manager API handlers for health, readiness, version, zones, and record search.
- [x] Add typed Manager API models aligned with frontend mock data.
- [x] Add DNS validation package for zone normalization, `.local` warning, `.internal` allowance, IP validation, CNAME exclusivity, and TTL ranges.
- [x] Add RBAC default role matrix and unit tests.
- [x] Add audit event model and append-only in-memory appender.
- [x] Add PostgreSQL migration foundation.
- [x] Add OpenAPI draft.
- [x] Add Agent CLI, config loading, health endpoint/command, preflight functions, and renderer stubs.
- [x] Add root Makefile commands.

## Phase 1: DNS Engine Proof of Concept

Slice 4 tasks:

- [x] Make `deploy/lab` resolve `repo.corp.internal` through dnsdist -> Unbound -> PowerDNS.
- [x] Add reproducible PowerDNS PostgreSQL schema/seed validation for `corp.internal.`.
- [x] Add `dig`-based smoke checks for PowerDNS, Unbound, dnsdist UDP, and dnsdist TCP on high lab ports.
- [x] Demonstrate strict air-gap behavior for unknown external names with a refused `example.com` query.
- [x] Bind lab DNS/API host ports to `127.0.0.1`.
- [x] Add `make lab-logs` and `make lab-dns-smoke`.
- [x] Add Manager PowerDNS provider smoke proof for health/list/export/apply/delete.
- [x] Add ADR 0002 for the lab data-plane and provider boundary.

Slice 14 tasks:

- [x] Add HA/multi-site topology models and migration.
- [x] Add protected topology site, cluster, resolver-pool, edge-pool, replication, TSIG, and failover APIs.
- [x] Add topology validation with pass/warning/fail findings.
- [x] Keep topology apply disabled by default and make apply desired-state only.
- [x] Add redacted TSIG key generation, rotation, and revoke foundation.
- [x] Extend agent rendering for primary/secondary authoritative, resolver fallback, and dnsdist backend pools.
- [x] Add HA Compose profile with high loopback ports.
- [x] Add HA, zone replication, and failover smoke scripts.
- [x] Add topology metrics/alerts/dashboard/support-bundle summaries.
- [x] Add ADR 0012 and HA topology operations docs.

Future tasks:

- [ ] Prove real PowerDNS AXFR/IXFR transfers with TSIG in lab.
- [ ] Finalize TSIG encryption-at-rest and custody policy.
- [ ] Add anycast/BGP or VRRP/keepalived production failover integration if approved.
- [ ] Capture component version matrix and OSS notices.

## Phase 2: Control Plane Foundation

Current Slice 2 tasks:

- [x] Wire Manager API to PostgreSQL.
- [x] Add config-driven database connection through `HEXDNS_DATABASE_URL`.
- [x] Add migration runner command: `hexdns-manager migrate`.
- [x] Add `make migrate-manager`.
- [x] Implement repositories for zones, record sets, record values, and audit events.
- [x] Implement `GET /api/v1/zones`.
- [x] Implement `POST /api/v1/zones`.
- [x] Implement `GET /api/v1/zones/{id}`.
- [x] Implement `PATCH /api/v1/zones/{id}`.
- [x] Implement `DELETE /api/v1/zones/{id}` as soft pending-delete.
- [x] Implement `GET /api/v1/zones/{id}/records`.
- [x] Implement `POST /api/v1/zones/{id}/records`.
- [x] Implement `PATCH /api/v1/records/{id}`.
- [x] Implement `DELETE /api/v1/records/{id}` as disabled record value.
- [x] Implement `GET /api/v1/records/search`.
- [x] Require idempotency keys on mutations and record them in audit events.
- [x] Add validation for zone names, record names, record values, TTL, duplicate values, and CNAME conflicts.
- [x] Update OpenAPI for Slice 2 CRUD.
- [x] Add unit and API tests for validators and CRUD behavior.

Future tasks:

- [x] Implement local user auth and secure password storage.
- [x] Add first-user bootstrap for Platform Admin.
- [x] Add bearer session login/logout/me APIs.
- [x] Add hashed API token creation/list/revoke APIs.
- [x] Add RBAC middleware and route-level permission checks.
- [x] Protect existing zone, record, DNS provider, and DNS apply APIs.
- [x] Add direct DNS apply guard with `HEXDNS_ALLOW_DIRECT_DNS_APPLY=false` by default.
- [x] Add actor/request/idempotency metadata to audit events.
- [x] Update lab smoke to bootstrap/login/create scoped API token and explicitly enable lab direct apply.
- [ ] Implement idempotency replay cache and retention policy.
- [ ] Add change request persistence and basic approval workflow.
- [ ] Add generated or validated OpenAPI process.
- [ ] Add integration tests against PostgreSQL.

## Phase 3: Node Agent and Config Application

Current Slice 3 DNS engine abstraction tasks:

- [x] Add Manager API DNS provider interface.
- [x] Add dry-run diff model before apply.
- [x] Add apply result model.
- [x] Implement `MockProvider` for tests and development.
- [x] Implement `PowerDNSProvider` HTTP client skeleton.
- [x] Add config for PowerDNS API URL/API key/server ID without hardcoded secrets.
- [x] Add DNS provider health/list/plan/apply/export endpoints.
- [x] Add audit events for planned/applied/failed DNS engine actions.
- [x] Add tests using `MockProvider`.
- [x] Update OpenAPI and lab docs.

Future tasks:

- [x] Implement node enrollment tokens.
- [x] Implement dev bearer node credentials with hashed storage.
- [x] Add mTLS-ready package boundaries for future certificate bootstrap and rotation.
- [x] Implement desired-state polling from Manager API.
- [x] Prove PowerDNS provider mutations against `deploy/lab` through explicit DNS provider plan/apply actions.
- [x] Render PowerDNS, Unbound, and dnsdist configs from Manager desired state.
- [x] Stage, validate, apply, and promote configs locally with apply disabled by default.
- [x] Store last-known-good config marker.
- [x] Add file-level rollback command.
- [x] Report node heartbeat, preflight, service health, and config apply results to Manager.
- [x] Add `make lab-agent-smoke`.
- [x] Add optional Manager dev-local CA and CSR signing foundation.
- [x] Keep agent private keys local and add CSR generation/cert storage commands.
- [x] Add certificate renewal endpoint and `hexdns-agent cert-renew`.
- [x] Add signed desired-state payload metadata with Ed25519 and explicit dev key auto-create.
- [x] Add agent desired-state signature verification that fails closed when required.
- [x] Add post-apply health gate and mark last-known-good only after health passes.
- [x] Record signature, service reload, health gate, rollback, and certificate metadata in Manager node health/apply APIs.
- [x] Add `make lab-agent-secure-smoke`.
- [x] Add hardened service controller interface with no-op, command, systemd, and container foundations.
- [x] Keep real service reload and restart disabled by default.
- [x] Add staged config validation for manifest, checksums, non-empty files, and role-required files.
- [x] Add local DNS probe package for UDP/TCP DNS checks and expected RCODE/answer validation.
- [x] Update agent apply/poll-once health gate to validate, promote, reload/status-check, probe, and then mark last-known-good.
- [x] Store validation, reload, DNS probe, health-gate, and rollback details in Manager apply/health records.
- [x] Add `make lab-service-health-smoke`.
- [ ] Finalize production mTLS trust policy, CA custody, and certificate rotation windows.
- [ ] Finalize production service reload command policy for systemd/container modes.
- [ ] Add production DNS probe inventory generation from Manager desired state.
- [ ] Finalize automatic rollback policy after failed live service health when reload is enabled.

## Phase 4: Safe DNS Workflow

Slice 6 tasks:

- [x] Add change request domain models and persistence.
- [x] Add diff engine for zone and record changes.
- [x] Add deterministic risk scoring policy.
- [x] Add approval policy foundations and self-approval prevention.
- [x] Add config gates for low-risk auto-approval and workflow DNS execution.
- [x] Add protected change request APIs for create/list/get/update/submit/approve/reject/cancel/execute/diff/rollback-plan.
- [x] Execute approved single-item workflow changes through the DNS provider interface.
- [x] Update Manager desired state only after provider success.
- [x] Add rollback plan generation.
- [x] Add workflow audit events and tests.
- [x] Add `make lab-workflow-smoke`.

Future tasks:

- [x] Add scheduled change APIs with manual due-run and scheduler disabled by default.
- [x] Add rollback execution for supported record create/update/delete rollback plans, guarded by config.
- [x] Add multi-item workflow execution with explicit sequential partial-success handling.
- [x] Enforce approval quorum by distinct principal.
- [x] Prevent API-token owner self-approval.
- [x] Add stale-diff revalidation and blocking before execution.
- [x] Add per-item execution and rollback results.
- [x] Add `make lab-rollback-smoke`.
- [ ] Add import/export for zone files.
- [ ] Add reverse DNS helper workflows.
- [ ] Add production scheduler topology.
- [ ] Add zone-level rollback policy and execution if approved.
- [ ] Add full idempotency replay response retention.

## Phase 5: Offline Installer and Packaging

Future tasks:

- [x] Define initial dev offline bundle layout.
- [x] Add checksum manifest creation and verification commands.
- [x] Add dev offline bundle smoke target.
- [x] Add production-style generated offline bundle layout.
- [x] Add manifest schema, checksum verification, and tamper smoke.
- [x] Add bundle signing foundation with explicit dev Ed25519 mode.
- [x] Add image mirroring save/load/verify foundations.
- [x] Add package mirror placeholders and verification script.
- [x] Add dry-run installer/preflight/upgrade/rollback/uninstall foundations.
- [x] Add OSS notices and SBOM placeholder.
- [ ] Package Manager API, Agent, frontend build, migrations, engine configs, licenses, SBOM, and docs.
- [ ] Add single-node lab installer.
- [ ] Add three-node HA installer.
- [ ] Add upgrade and rollback scripts.
- [x] Add support bundle export with default secret redaction.
- [ ] Add production bundle signing, mirrored image packaging, full OSS notices, and SBOM generation.

## Phase 6: Observability, Backup, and Operations

Future tasks:

- [x] Add Prometheus-compatible Manager metrics.
- [x] Add health and operational status aggregation APIs.
- [x] Add protected diagnostics, metrics summary, active alerts, and acceptance-run APIs.
- [x] Add acceptance-run persistence.
- [x] Add agent metrics, diagnostics, and redacted config-dump commands.
- [x] Add Prometheus alert-rule and Grafana dashboard foundations.
- [x] Add support-bundle observability snapshots.
- [x] Add lab/installer acceptance automation.
- [x] Add backup manifest format.
- [x] Add manual backup API and lab smoke.
- [x] Add restore plan API and compatibility/safety checks.
- [x] Add lab-safe DR drill that verifies backup and restore planning without destructive restore.
- [ ] Add scheduled backup jobs.
- [ ] Add production restore execution workflow and compatibility checks.
- [ ] Add certificate expiry and node version drift checks.
- [ ] Add long-term metrics retention and production alert delivery integration.
- [ ] Add production log shipping or local log rotation policy.
- [x] Add HA/multi-site DNS topology observability signals.
- [x] Add real PowerDNS AXFR lab proof with isolated primary/secondary databases and runtime TSIG metadata.
- [x] Add Manager replication status checker for primary/secondary SOA serial comparison.
- [x] Add TSIG rotation planning and rotation-due APIs.
- [x] Add TSIG/open-transfer lab smoke.
- [x] Add TSIG encryption-at-rest foundation with disabled/file-key/dev-auto modes.
- [x] Add TSIG custody status, deprecate/revoke lifecycle APIs, and encryption status metadata.
- [x] Add replication SLO status/history APIs and metrics.
- [x] Add honest IXFR smoke that reports proven or documented-not-proven status.
- [x] Add HA installer, upgrade, and rollback dry-run topology planning scripts.
- [x] Add production HA inventory validation, deployment plan APIs, rollout/rollback wave simulation, and HA acceptance dry-run smokes.
- [ ] Add HA observability topology for multi-Manager deployments.
- [x] Add DR drill documentation.

## Phase 7: Security Hardening

Future tasks:

- [ ] Complete threat model.
- [ ] Add security regression tests for RBAC, mTLS, resolver ACLs, and AXFR.
- [x] Add configurable password policy, failed-login lockout foundation, session listing/revocation, and API token rotation/reporting.
- [x] Add break-glass admin foundation that is disabled by default and audited when activated.
- [x] Add audit hash-chain foundation with integrity status, verification, and export APIs.
- [x] Add local secret scanners for repo, bundle, support bundle, and logs.
- [x] Add backup encryption policy status and compliance summary/report APIs.
- [x] Add security hardening, audit integrity, and compliance smoke targets.
- [x] Add disabled-by-default LDAP/OIDC identity provider foundations and group mapping validation APIs.
- [x] Add MFA-ready policy placeholders and compliance warnings.
- [x] Add local JSONL audit export plus local file audit anchoring.
- [x] Add executable AES-256-GCM backup archive encryption for file-key/dev-auto modes.
- [x] Add identity, audit-anchor, and encrypted-backup smoke targets.
- [x] Add optional internal-zone DNSSEC planning/status/trust-anchor foundation, PowerDNS DNSSEC provider boundary, agent trust-anchor rendering, observability signals, and lab DNSSEC smoke.
- [x] Add disabled-by-default secure DNS transport planning/rendering foundation for dnsdist DoT/DoH, honest DoQ unsupported status, observability signals, and lab secure DNS smoke.
- [ ] Add full audit immutability controls beyond hash-chain tamper evidence.
- [x] Add TSIG secret encryption-at-rest tests and custody redaction checks.
- [x] Add secret redaction tests.
- [ ] Add dependency/SBOM and license verification.
- [ ] Add production hardening guide.

## Phase 8-9: Pilot and GA

Future tasks:

- [ ] Run air-gapped lab installation.
- [ ] Import realistic customer-style zones.
- [ ] Simulate node failures and upgrades.
- [ ] Establish performance baselines.
- [x] Add backend RC release checklist, frontend API contract fixtures, API contract smoke, and RC validation script.
- [x] Add final internal RC version file, Manager/Agent/frontend version consistency, RC bundle target, demo smoke, UAT guide, operator quickstart, demo script, and client deployment summary.
- [ ] Finalize GA release notes, support handoff, and signed GA bundle.

---

Historical checklist notice (2026-07-12): this file is preserved as a read-only legacy source. All 205 checklist entries are mapped through `LEG-IT-*` identifiers in `docs/planning/HEXDNS_DELIVERY_TRACKER.csv`, which is the canonical source for status, dependencies, acceptance criteria and evidence. A checked box here is not current-SHA Definition-of-Done evidence.

# HexDNS Airgap Implementation Context

## Product Scope

HexDNS Airgap is an on-premises and air-gapped enterprise DNS management platform. The product packages a branded control plane around proven DNS engines instead of implementing DNS protocol serving from scratch.

The product layer owns:

- Manager API and future admin CLI.
- RBAC, audit, validation, approval workflow, rollback design, and evidence export.
- Desired-state storage in PostgreSQL.
- Node inventory, enrollment, health, config rendering, and safe apply orchestration.
- Offline installation, backup/restore, support bundles, release metadata, and OSS notices.

The DNS data plane owns DNS query serving:

- PowerDNS Authoritative with PostgreSQL backend for authoritative zones.
- Unbound for recursive/caching resolver behavior.
- dnsdist for DNS edge, ACLs, load balancing, metrics, and future encrypted DNS listeners.

## Architecture Summary

The repository now separates the generated frontend from the non-frontend product foundation:

- `hexdns-console/`: existing Lovable React/TypeScript frontend. It is read-only for this slice except for reading mock contracts.
- `services/manager-api/`: Go Manager API foundation.
- `services/agent/`: Go Node Agent foundation.
- `deploy/lab/`: Docker Compose lab skeleton for PostgreSQL, PowerDNS Authoritative, Unbound, and dnsdist.
- `scripts/dev/` and `scripts/airgap/`: placeholders for future developer and offline bundle automation.
- `docs/adr/`: architecture decision records.

The Manager API is not in the DNS data path. If the Manager API or control PostgreSQL is down, the DNS engines must continue serving last-known-good configuration. Agent safe-apply and rollback behavior are future slices.

## MVP Boundaries

MVP focus from the docs:

- Classic DNS over UDP/TCP 53.
- Authoritative zones and record management.
- Recursive resolver ACLs that avoid open resolver defaults.
- RBAC and audit.
- Validation, dry-run/diff, approval, and rollback design for dangerous operations.
- Offline install and upgrade model.
- Backup/restore and observability.
- PowerDNS, Unbound, and dnsdist integration through process boundaries.

Future scope:

- DNSSEC workflows.
- DNS-over-TLS, DNS-over-HTTPS, and DNS-over-QUIC.
- XFR-over-TLS.
- Policy DNS/RPZ.
- DHCP/IPAM and Kubernetes integrations.
- Advanced threat analytics.

## Frontend State Already Present

The existing `hexdns-console/` app contains mock types, validators, and data for:

- Zones: `corp.internal`, `prod.corp.internal`, `dev.corp.internal`, `infra.corp.internal`, and `0.10.in-addr.arpa`.
- Records: A, AAAA, CNAME, TXT, MX, NS, SOA, SRV, PTR, and CAA examples.
- Nodes: Manager, hidden primary, authoritative secondaries, resolvers, and dnsdist edge nodes across DC1/DC2.
- Change requests, audit events, alerts, users, API tokens, TSIG keys, backups, and OSS component listings.

This slice mirrors the zone and record mock shapes in the initial Manager API responses. It does not change or redesign the frontend.

## Current Implementation State

- Manager API is PostgreSQL-backed by default through `HEXDNS_DATABASE_URL`.
- `hexdns-manager migrate` applies SQL files from `services/manager-api/migrations` using a `schema_migrations` table.
- The API response shape follows the TRD response envelope and the frontend mock field names.
- Zone CRUD and record CRUD are implemented for the control-plane desired state.
- Zone delete is a safe soft-delete that marks a zone `pending_delete`.
- Record delete disables a record value rather than physically deleting it.
- Mutations require `Idempotency-Key` and record it in `audit_events`; the current guarded workflow/provider lanes retain exact replay responses where their contract requires it, while broader endpoint-wide replay coverage remains a documented gap.
- Mutations write audit events in the same repository transaction where PostgreSQL is used.
- TTL validation exposes configurable ranges. The current default policy is 30 to 604800 seconds until a final product policy is decided.
- Authentication and session management are implemented for local Manager sessions and the same-origin console BFF. API mode exposes only an opaque secure session cookie to the browser; Manager/Keycloak bearer credentials remain server-side. RBAC middleware is authoritative; mock role selection is isolated to mock mode. Production identity-provider ceremony, MFA enrollment, HA/failover and independent acceptance remain open.
- Slice 3 adds a Manager API DNS provider boundary with a test/dev `mock` provider and a PowerDNS HTTP skeleton.
- Slice 4 proves the lab DNS path: client -> dnsdist -> Unbound -> PowerDNS Authoritative -> PostgreSQL for `corp.internal.`.
- Slice 4 implements PowerDNS provider mutations for explicit provider actions: create/delete zone and record-set upsert/delete. These are lab-proven, not production rollout automation.
- `HEXDNS_DNS_PROVIDER=mock` is the default. `powerdns` requires `HEXDNS_POWERDNS_API_URL`, `HEXDNS_POWERDNS_API_KEY`, and optional `HEXDNS_POWERDNS_SERVER_ID`.
- DNS provider endpoints can plan/apply through the provider interface. Normal Manager zone/record CRUD still does not automatically mutate DNS engines.
- Migration 032 adds a bounded per-zone Manager desired-state projection and immutable change-set ledger. `GET /api/v1/zones/{id}/desired-state` returns a deterministic generation-zero compatibility baseline or the verified managed projection. `POST /api/v1/zones/{id}/change-sets` requires exact expected generation/hash and complete RRset operations; it is disabled by default through `HEXDNS_ENABLE_ZONE_CHANGE_SETS=false`.
- A successful zone change set changes Manager PostgreSQL only. It does not call PowerDNS, deliver to the Agent, change an SOA serial, reload a service or prove a DNS answer. After a zone's first real change set, legacy Manager mutation lanes reject that zone; the first-opt-in provider-call race and target Agent writer fence remain open.
- DNS engine plan/apply/export actions emit audit events through the existing audit store.
- `make lab-dns-smoke` proves direct PowerDNS, Unbound stub resolution, dnsdist UDP/TCP resolution, external-name refusal, and Manager PowerDNS provider apply for a disposable record.
- Slice 5 adds local bootstrap/login auth, bcrypt password hashing, bearer sessions, hashed API tokens, RBAC route guards, and actor-aware audit metadata.
- `POST /api/v1/auth/bootstrap` can create the first Platform Admin exactly once. After a user exists, bootstrap returns conflict.
- Health, readiness, version, bootstrap, and login are public. Existing zone, record, DNS provider, and token APIs require bearer auth and RBAC permissions.
- Direct DNS provider apply is disabled by default through `HEXDNS_ALLOW_DIRECT_DNS_APPLY=false`. The lab Manager profile sets it to `true` explicitly for smoke testing.
- Slice 6 adds change-request workflow foundations: draft/create/list/get/update, submit with validation/diff/risk/rollback-plan generation, approve/reject/cancel, and explicit workflow execution.
- Workflow execution is disabled by default through `HEXDNS_ENABLE_WORKFLOW_DNS_EXECUTION=false`. The lab Manager profile sets it to `true` only for workflow smoke testing.
- Workflow execution uses the DNS provider interface and updates Manager desired state only after provider success.
- Slice 7 adds workflow hardening: distinct-principal approval quorum, multi-item planning/execution, stale-diff blocking, scheduled execution APIs, manual due-run endpoint, and guarded rollback execution for record create/update/delete rollback plans.
- Critical requests require two distinct approver principals by default. Low, medium, and high requests require one approval unless low-risk auto-approval is explicitly enabled.
- API-token approval identity uses the token owner as the approval principal where available, so a token owned by the requester cannot approve the request.
- Multi-item workflow execution is sequential and non-transactional across DNS provider operations. Execution stops on first failure, records per-item results, and leaves rollback eligibility for applied items.
- Workflow execution remains disabled by default through `HEXDNS_ENABLE_WORKFLOW_DNS_EXECUTION=false`.
- Workflow rollback remains disabled by default through `HEXDNS_ENABLE_WORKFLOW_ROLLBACK=false`. The lab Manager profile enables it only for rollback smoke testing.
- Scheduling atomically creates a durable PostgreSQL job. `POST /api/v1/change-requests/run-due` remains a manual compatibility runner and requires `HEXDNS_ENABLE_WORKFLOW_SCHEDULER=true`. Automatic due dispatch additionally requires `HEXDNS_ENABLE_WORKFLOW_SCHEDULER_WORKER=true` and workflow DNS execution; all three controls default off outside the lab scenarios that explicitly exercise them.
- Zone delete is planned/risk-scored as critical, but actual zone-delete execution and zone rollback execution are still deferred.
- Slice 8 adds Manager-side node enrollment and agent control-channel foundations.
- Node enrollment tokens are one-time bearer tokens returned once and stored only as hashes.
- Enrolled agents receive a bearer node credential for dev/lab use; the Manager stores only the credential hash, applies a bounded credential expiry, supports bearer-authenticated rotation with a short previous-credential overlap, and rejects disabled or expired node credentials. The Agent persists Manager-issued credential expiry metadata and automatically rotates state-owned bearer credentials inside a bounded pre-expiry window.
- Agent APIs are separate from user/API-token auth: `/api/v1/agent/*` uses node credentials and does not accept normal user RBAC tokens.
- Manager node APIs cover enrollment-token administration, node inventory, desired-state set/get, health, preflight, service-health, heartbeat, and config-apply results.
- The Agent supports `run`, `enroll`, `poll-once`, `render`, `apply`, `rollback`, `health`, and `preflight` commands. No-command and `run` modes supervise local HTTP health endpoints plus continuous reconciliation with bounded jitter/backoff and graceful shutdown; `poll-once` remains the compatibility command.
- Local reconciliation state uses atomic replacement and records pending/attempt status so a verified active-plus-LKG restart can complete without duplicate activation. This is version-based recovery, not a durable signed inbox/highest-seen/fencing protocol.
- Agent config rendering writes deterministic PowerDNS, Unbound, and dnsdist config files into a staged directory with a checksum manifest.
- Agent apply is dry-run by default. File promotion requires `HEXDNS_AGENT_ALLOW_APPLY=true` or `allowApply: true` in agent config.
- Service reload remains disabled by default. Slice 8 adds no-op and systemd service-controller boundaries, but does not call `systemctl`.
- Agent local state stores the node credential, credential expiry metadata, active config version, and last-known-good marker under the configured state directory.
- `make lab-agent-smoke` proves token creation, one-time enrollment, desired-state polling, config render/promote in a temp dev state dir, heartbeat/config-apply reporting, and Manager health visibility.
- Lab Docker image names are development placeholders. Air-gapped use requires mirroring images into an internal registry or packaging them into the offline bundle.
- Slice 9 adds an optional Manager PKI foundation. `HEXDNS_PKI_MODE=disabled` remains the default; `dev-local-ca` creates a local development CA only when `HEXDNS_PKI_DEV_AUTO_CREATE=true`.
- Agents can generate local private keys and CSRs during enrollment. Manager may sign the CSR and return a node certificate and CA chain, but Manager never creates or receives the Agent private key. The B0013 candidate binds CSR Common Name and complete DNS SANs to the requested/authenticated node hostname.
- Node certificate fingerprint, subject, and expiry metadata are stored on the Manager node record and exposed through node health/inventory APIs. Migration 021 adds fingerprint-only bounded previous-identity overlap rows for renewal response-loss recovery; the current-worktree secure-Agent lab applied it successfully to fresh PostgreSQL.
- `POST /api/v1/agent/certificates/renew` renews a node certificate when PKI is enabled. The Agent validates key/chain/usage/validity before per-file atomic symlink-safe replacement and records locally observed fingerprint/expiry. An opt-in Agent scheduler now checks the local certificate immediately and at a bounded interval, retries failed renewal without replacing the current identity, and remains disabled by default. Cross-file generation activation, reconnect-before-retirement, revocation/cleanup or CA-rollover workflow remain absent.
- Slice 9 adds optional desired-state signing with Ed25519. `HEXDNS_DESIRED_STATE_SIGNING_ENABLED=false` remains the default; dev keys are only created when `HEXDNS_DESIRED_STATE_SIGNING_DEV_AUTO_CREATE=true`.
- Agent desired-state signature verification is fail-closed when `verifyDesiredStateSignature=true`: a local trust-key file is required and embedded key metadata cannot override it. Expiry enforcement requires a nonce, a fresh bounded issue time, a future expiry and exact node scope.
- Agent apply now separates staged promotion from last-known-good marking. Last-known-good is marked only after the health gate passes.
- Service reload remains disabled by default. Slice 9 records `skipped` reload status in dev/lab and does not call `systemctl` unless future production service-control policy is finalized.
- `make lab-agent-secure-smoke` is the supported lab path for CSR enrollment, pinned-key signed desired-state verification, expiry checking, health-gated file promotion, `cert-info`, and `cert-renew`. The current-worktree run passed against a fresh migration-complete PostgreSQL fixture. It still uses `auto` over an HTTP-only internal lab Manager, so it is certificate/signature/reconciliation evidence, not a TLS or mTLS handshake.
- Slice 10 adds backup/restore/support/offline artifact foundations. The Manager can create tar.gz backup archives with JSON manifests, verify archive checksums, generate dry-run restore plans, and create sanitized support bundles.
- Restore execution is disabled by default through `HEXDNS_ENABLE_RESTORE=false`; restore planning remains available for DR validation.
- Backup archives use portable JSON exports of Manager desired state, node inventory, workflow state, OpenAPI, migrations, and metadata. They are not encrypted in Slice 10.
- Support bundles are sanitized by default and redact typed structs, maps, and known token/password/private-key markers before writing diagnostics.
- `scripts/airgap/create-dev-offline-bundle.sh` builds Manager/Agent binaries with Docker and creates a dev offline artifact bundle with docs, migrations, OpenAPI, lab configs, scripts, checksums, and placeholders for SBOM/licenses. It is not a production installer.
- Slice 11 adds a production-style offline bundle foundation. `scripts/airgap/create-offline-bundle.sh` creates a generated bundle with binaries, migrations, OpenAPI, docs, sanitized lab/compose files, installer scripts, image/package mirror placeholders, OSS notices, SBOM placeholder, checksums, manifest, and signature placeholder.
- Offline bundle verification checks manifest schema, manifest checksum, artifact checksums, and known forbidden secret markers. `make offline-bundle-tamper-smoke` proves verification fails after artifact tampering.
- Bundle signing is disabled by default. Explicit dev Ed25519 signing is available only with `HEXDNS_BUNDLE_SIGNING_ENABLED=true` and a configured private key path; production signing key custody is still undecided.
- Slice 11 installer scripts are dry-run first. Mutating install/upgrade paths require `--yes`; uninstall still refuses destructive removal until production uninstall policy is finalized.
- Image and package mirroring scripts are foundations only. They document the required image/package layout but do not require internet access at target runtime.
- `make lab-dr-drill` performs a lab-safe DR drill by creating/verifying a backup, generating a restore plan, and confirming restore execution remains blocked by default. `make restore-plan-smoke` additionally restarts the lab Manager with restore explicitly enabled and verifies the non-destructive archive/artifact rehearsal path.
- Slice 12 adds production observability foundations without external telemetry: Manager Prometheus text metrics, protected ops status/diagnostics/alerts/acceptance APIs, active alert evaluation, Grafana/Prometheus assets, agent metrics/diagnostics commands, redaction helpers/tests, and installer/lab acceptance smokes.
- `/metrics` is enabled by default and public unless `HEXDNS_METRICS_REQUIRE_AUTH=true`. High-cardinality node labels are omitted unless `HEXDNS_METRICS_INCLUDE_HIGH_CARDINALITY=true`.
- Support bundles now include sanitized observability snapshots: metrics, ops status, diagnostics, active alerts, acceptance summaries, and a redaction report.
- Observability data is process-local and file/DB-backed where implemented. Long-term metrics retention, Alertmanager integration, production log shipping, and multi-Manager observability are future work.
- Slice 13 adds agent service-control hardening and live health-gated validation. Agents validate staged config manifests, optionally run configured service validation/reload/status commands, run local UDP/TCP DNS probes, and mark last-known-good only after the health gate passes.
- Agent service reload remains disabled by default. The default service controller is `noop`; `command`, `systemd`, and `container` modes require explicit configuration in lab/compatibility profiles. The production runtime profile rejects `command`/`container` controllers, configured service command strings, reload without `systemd`, and service restart; the `systemd` controller uses fixed argv, while production units, non-root activation gateways, and daemon read-back remain target work.
- Automatic rollback after health-gate failure remains disabled by default. It only runs when `HEXDNS_AGENT_AUTO_ROLLBACK_ON_HEALTH_FAILURE=true` and rollback is allowed.
- `make lab-service-health-smoke` proves signed desired-state polling, staged validation, reload-skipped behavior, DNS probes through dnsdist, health-gate pass, and Manager-recorded validation/probe/health status.
- Slice 14 adds HA/multi-site topology foundations: site models, authoritative clusters, hidden-primary and secondary roles, resolver pools, edge pools, zone replication policy/status, redacted TSIG key metadata, failover planning/events, topology validation, and guarded topology apply.
- Topology apply is disabled by default through `HEXDNS_ENABLE_TOPOLOGY_APPLY=false`. When explicitly enabled for lab/dev, topology apply writes Manager node desired state only; agents still perform local health-gated apply.
- Agent rendering now supports topology-aware PowerDNS primary/secondary, Unbound site-local/fallback authoritative backends, and dnsdist resolver-pool backends.
- `make lab-ha-smoke`, `make lab-zone-replication-smoke`, `make lab-tsig-transfer-smoke`, and `make lab-failover-smoke` prove the HA profile DNS paths on high loopback ports without changing the existing default lab.
- Slice 15 changes the HA lab from shared/seeded primary-secondary data to isolated PowerDNS primary and secondary PostgreSQL backends. The secondary receives `corp.internal.` through PowerDNS AXFR using runtime TSIG metadata, and the smokes prove SOA serial match, primary-side record replication, unauthenticated AXFR refusal, and secondary-backed failover.
- Slice 16 adds TSIG secret encryption-at-rest foundations, TSIG custody status, deprecate/revoke lifecycle APIs, replication SLO fields/history APIs, IXFR honesty smoke output, HA topology examples, and dry-run HA install/upgrade/rollback planning scripts.
- TSIG encryption remains disabled by default for compatibility. `file-key` mode is available for production-style custody validation, and `dev-auto` requires explicit opt-in. Existing unencrypted TSIG data is not silently migrated.
- The HA lab is not production-ready. It proves AXFR in the current PowerDNS lab. IXFR is reported honestly as proven or documented-not-proven by `make lab-ixfr-smoke`. Anycast/BGP, VRRP/keepalived, production mTLS policy, production service reload, and automated HA upgrade execution remain future work.

## Developer Commands

From the repository root:

```bash
make lab-up
make lab-dns-smoke
make migrate-manager
make run-manager
make test
make lint
```

`make migrate-manager` and `make run-manager` use `MANAGER_DATABASE_URL`, defaulting to the lab PostgreSQL published on `host.docker.internal:15432` for Docker-based development.

DNS provider selection:

```bash
HEXDNS_DNS_PROVIDER=mock
HEXDNS_DNS_PROVIDER=powerdns
HEXDNS_POWERDNS_API_URL=http://127.0.0.1:8081
HEXDNS_POWERDNS_API_KEY=<set from secret source>
HEXDNS_POWERDNS_SERVER_ID=localhost
HEXDNS_ALLOW_DIRECT_DNS_APPLY=false
HEXDNS_AUTO_APPROVE_LOW_RISK=false
HEXDNS_ENABLE_WORKFLOW_DNS_EXECUTION=false
HEXDNS_REQUIRED_APPROVALS_LOW=1
HEXDNS_REQUIRED_APPROVALS_MEDIUM=1
HEXDNS_REQUIRED_APPROVALS_HIGH=1
HEXDNS_REQUIRED_APPROVALS_CRITICAL=2
HEXDNS_MAX_CHANGE_ITEMS=10
HEXDNS_BLOCK_STALE_DIFF_EXECUTION=true
HEXDNS_ENABLE_WORKFLOW_SCHEDULER=false
HEXDNS_ENABLE_WORKFLOW_SCHEDULER_WORKER=false
HEXDNS_WORKFLOW_SCHEDULER_POLL_INTERVAL_MS=1000
HEXDNS_WORKFLOW_SCHEDULER_CLAIM_TTL_SECONDS=30
HEXDNS_WORKFLOW_SCHEDULER_BATCH_SIZE=1
HEXDNS_WORKFLOW_SCHEDULER_RETRY_BASE_SECONDS=2
HEXDNS_WORKFLOW_DISPATCH_RECOVERY_AFTER_SECONDS=60
HEXDNS_PROVIDER_MUTATION_RECOVERY_AFTER_SECONDS=60
HEXDNS_ENABLE_WORKFLOW_ROLLBACK=false
HEXDNS_AGENT_ALLOW_APPLY=false
HEXDNS_AGENT_ALLOW_SERVICE_RELOAD=false
HEXDNS_PKI_MODE=disabled
HEXDNS_PKI_DEV_AUTO_CREATE=false
HEXDNS_DESIRED_STATE_SIGNING_ENABLED=false
HEXDNS_DESIRED_STATE_SIGNING_DEV_AUTO_CREATE=false
HEXDNS_AGENT_VERIFY_DESIRED_STATE_SIGNATURE=false
HEXDNS_AGENT_HEALTH_GATE_ENABLED=true
HEXDNS_AGENT_AUTO_ROLLBACK_ON_HEALTH_FAILURE=false
HEXDNS_ENABLE_RESTORE=false
HEXDNS_RESTORE_REQUIRE_CONFIRMATION=true
HEXDNS_BACKUP_DIR=./.hexdns-backups
HEXDNS_SUPPORT_BUNDLE_DIR=./.hexdns-support
HEXDNS_BACKUP_RETENTION_DAYS=30
HEXDNS_BACKUP_CLEANUP_INTERVAL_SECONDS=900
HEXDNS_BUNDLE_SIGNING_ENABLED=false
HEXDNS_BUNDLE_DEV_AUTO_CREATE_SIGNING_KEY=false
HEXDNS_METRICS_ENABLED=true
HEXDNS_METRICS_PATH=/metrics
HEXDNS_METRICS_REQUIRE_AUTH=false
HEXDNS_METRICS_INCLUDE_HIGH_CARDINALITY=false
HEXDNS_LOG_FORMAT=json
HEXDNS_LOG_LEVEL=info
HEXDNS_LOG_REDACT_SECRETS=true
HEXDNS_AGENT_SERVICE_CONTROLLER=noop
HEXDNS_AGENT_ALLOW_SERVICE_RESTART=false
HEXDNS_AGENT_SERVICE_ACTION_TIMEOUT_SECONDS=15
HEXDNS_AGENT_ENABLE_CONFIG_VALIDATION=true
HEXDNS_AGENT_ENABLE_DNS_PROBES=true
HEXDNS_AGENT_DNS_PROBE_TIMEOUT_MS=2000
HEXDNS_AGENT_HEALTH_GATE_FAIL_ON_PROBE_ERROR=true
HEXDNS_ENABLE_TOPOLOGY_APPLY=false
HEXDNS_ENABLE_REPLICATION_CHECKS=true
HEXDNS_REPLICATION_CHECK_TIMEOUT_SECONDS=5
HEXDNS_REPLICATION_LAG_WARNING_SECONDS=300
HEXDNS_REPLICATION_LAG_CRITICAL_SECONDS=900
HEXDNS_REPLICATION_SLO_ENABLED=true
HEXDNS_TSIG_ROTATION_DAYS=90
HEXDNS_TSIG_ROTATION_OVERLAP_HOURS=24
HEXDNS_ENABLE_TSIG_AUTO_ROTATION=false
HEXDNS_SECRETS_ENCRYPTION_MODE=disabled
HEXDNS_SECRETS_KEY_FILE=
HEXDNS_SECRETS_KEY_ID=default
HEXDNS_SECRETS_DEV_AUTO_CREATE=false
HEXDNS_SECRETS_REQUIRE_ENCRYPTION_FOR_TSIG=false
HEXDNS_ENABLE_PRODUCTION_TOPOLOGY_APPLY=false
HEXDNS_REQUIRE_DEPLOYMENT_PLAN_FOR_TOPOLOGY_APPLY=true
HEXDNS_REQUIRE_BACKUP_BEFORE_TOPOLOGY_APPLY=true
HEXDNS_REQUIRE_ACCEPTANCE_FOR_DEPLOYMENT=true
HEXDNS_PASSWORD_MIN_LENGTH=14
HEXDNS_PASSWORD_REQUIRE_UPPER=true
HEXDNS_PASSWORD_REQUIRE_LOWER=true
HEXDNS_PASSWORD_REQUIRE_DIGIT=true
HEXDNS_PASSWORD_REQUIRE_SYMBOL=true
HEXDNS_PASSWORD_BLOCK_USERNAME=true
HEXDNS_PASSWORD_MAX_AGE_DAYS=0
HEXDNS_PASSWORD_HISTORY_COUNT=5
HEXDNS_PASSWORD_POLICY_MODE=warn
HEXDNS_LOGIN_MAX_FAILED_ATTEMPTS=5
HEXDNS_LOGIN_LOCKOUT_MINUTES=15
HEXDNS_SESSION_TTL_MINUTES=480
HEXDNS_SESSION_IDLE_TIMEOUT_MINUTES=60
HEXDNS_SESSION_ABSOLUTE_TIMEOUT_HOURS=12
HEXDNS_API_TOKEN_DEFAULT_TTL_DAYS=90
HEXDNS_API_TOKEN_MAX_TTL_DAYS=365
HEXDNS_API_TOKEN_INACTIVITY_DAYS=90
HEXDNS_API_TOKEN_ROTATION_WARNING_DAYS=14
HEXDNS_BREAK_GLASS_ENABLED=false
HEXDNS_BREAK_GLASS_REQUIRE_LOCAL=true
HEXDNS_BREAK_GLASS_TTL_MINUTES=30
HEXDNS_BACKUP_ENCRYPTION_MODE=disabled
HEXDNS_BACKUP_REQUIRE_ENCRYPTION=false
HEXDNS_BACKUP_ENCRYPTION_KEY_FILE=
HEXDNS_BACKUP_ENCRYPTION_DEV_AUTO_CREATE=false
HEXDNS_IDENTITY_PROVIDER=local
HEXDNS_LDAP_ENABLED=false
HEXDNS_OIDC_ENABLED=false
HEXDNS_MFA_ENABLED=false
HEXDNS_MFA_REQUIRED_FOR_ADMINS=false
HEXDNS_AUDIT_ANCHOR_DIR=./.hexdns-audit-anchors
HEXDNS_DNSSEC_ENABLED=false
HEXDNS_SECURE_DNS_ENABLED=false
```

Final internal RC version is `0.22.0-rc1`. Release docs, golden frontend API fixtures, UAT guide, operator quickstart, demo script, and client deployment summary are under `docs/release/`. The Admin Console supports mock mode and API mode against the Manager API contract.

## Decisions Needed

The open decisions are tracked in [docs/DECISIONS_NEEDED.md](/Users/anuragkumar/Desktop/airgap_dns/docs/DECISIONS_NEEDED.md).

# Goal Mode Codebase Map

Date: 2026-07-08
Repository: `/Users/anuragkumar/Desktop/hexdns`
Branch: `main`
Version: `0.22.0-rc3`
Goal mode phase: Phase 2

## Executive Summary

The repository contains a Docker-first, Go-backed Manager API, a Go node agent, a React/TanStack frontend, lab/on-prem compose templates, release tooling, and a large documentation set. The implementation is still source-branded as HexDNS Airgap even though the goal objective names the target product as HexDNS.

The codebase shape matches the documentation: strong UAT/lab surfaces exist, while production paths are intentionally guarded by disabled-by-default flags. The safest next work is evidence gathering, maturity scoring, security review, and a staged rename plan before any broad product-name or behavior changes.

## Repository Structure

Primary source areas:

| Path | Purpose |
|---|---|
| `services/manager-api` | Go Manager API, PostgreSQL store, migrations, DNS provider integrations, workflow, security, backup/restore, topology, observability, deployment planning. |
| `services/agent` | Go node agent for enrollment, desired-state polling, signed-state verification, rendering, health-gated apply, service actions, DNS probes, diagnostics. |
| `hexdns-console` | React 19 / TanStack frontend with mock and API modes, role-gated UI, Playwright E2E suites, endpoint contract fixtures. |
| `deploy/lab` | Docker Compose lab stack for PostgreSQL, PowerDNS, Unbound, dnsdist, HA lab profiles, Manager API profile. |
| `deploy/onprem` | Four-VM on-prem compose templates and README; production hardening and final installer are not complete. |
| `deploy/observability` | Prometheus alerts/config and Grafana dashboards. |
| `scripts` | Release, airgap, lab, security, compliance, and validation scripts. |
| `examples` | HA topology and TSIG/replication examples. |
| `docs` | Product, technical, operations, release, frontend, GA, and ADR documentation. |

Generated or dependency-heavy paths to avoid treating as primary source:

```text
.hexdns-airgap-bundles
.hexdns-airgap-work
.hexdns-rc-bundles
.hexdns-lab
.hexdns-backups
.hexdns-support
.hexdns-audit-anchors
.playwright-mcp
hexdns-console/node_modules
hexdns-console/dist
hexdns-console/playwright-report
hexdns-console/test-results
```

## Manager API

Entrypoint: `services/manager-api/cmd/hexdns-manager/main.go`

Important commands:

- `version`
- `migrate`
- default HTTP server mode

Key runtime defaults and flags:

- Config package: `services/manager-api/internal/config/config.go`
- Default listen address: `:8080`
- Optional TLS listen address: `:8443`
- PostgreSQL-backed store by default.
- DNS provider defaults to `mock`; lab can enable PowerDNS.
- Direct DNS apply is disabled unless `HEXDNS_ALLOW_DIRECT_DNS_APPLY=true`.
- Workflow execution, workflow rollback, workflow scheduler, restore execution, topology apply, production topology apply, TSIG auto-rotation, TSIG encryption requirement, backup encryption requirement, break-glass auth, LDAP, OIDC, MFA, DNSSEC, secure DNS, TLS, and CORS are disabled unless explicitly configured.
- Metrics are enabled by default at `/metrics`.

Important packages:

| Package | Responsibility |
|---|---|
| `internal/api` | HTTP routing, handlers, middleware, OpenAPI-facing behavior. |
| `internal/auth` | Local auth/session/token support. |
| `internal/audit` | Audit chain, integrity, export/anchor support. |
| `internal/backup` | Backup/restore metadata and encryption manager integration. |
| `internal/deployment` | Deployment profile, plan, simulation, acceptance support. |
| `internal/dns` | DNS provider abstraction, PowerDNS integration, mock provider, query/plan/apply surfaces. |
| `internal/dnsprobe` | DNS probe helpers. |
| `internal/pki` | Certificate/trust material support. |
| `internal/rbac` | Permission model and role mapping. |
| `internal/replication` | Zone replication and transfer status support. |
| `internal/secrets` | Secret storage/custody helpers. |
| `internal/security` | Password policy, auth events, compliance and hardening surfaces. |
| `internal/signing` | Desired-state signing and verification support. |
| `internal/store` | Store interface, PostgreSQL implementation, seed data. |
| `internal/topology` | HA topology validation/planning/state support. |
| `internal/workflow` | Change request lifecycle, approvals, execution, rollback, scheduling. |

Database migrations:

```text
001_control_plane.sql
002_audit_hash_chain.sql
003_backup_restore_support.sql
004_workflow_hardening.sql
005_node_control_plane.sql
006_desired_state_signing.sql
007_observability_diagnostics.sql
008_agent_service_health.sql
009_ha_topology.sql
010_zone_replication.sql
011_tsig_key_management.sql
012_production_topology_apply.sql
013_security_hardening.sql
014_enterprise_identity.sql
015_audit_backup_encryption.sql
016_dnssec.sql
017_secure_dns_transports.sql
018_deployment_plans.sql
019_acme_dns01_integration.sql
```

Main API route groups:

- Health/version/metrics: `/healthz`, `/readyz`, `/api/v1/version`, `/metrics`
- Auth: `/api/v1/auth/*`
- Security/compliance: `/api/v1/security/*`
- Audit: `/api/v1/audit/*`
- Nodes and enrollment: `/api/v1/nodes/*`, `/api/v1/enrollments/*`, agent node-auth endpoints
- Zones/records/search: `/api/v1/zones/*`, `/api/v1/search/records`
- DNSSEC: `/api/v1/zones/{id}/dnssec*`
- Secure DNS transports: `/api/v1/secure-dns/*`
- ACME DNS-01: `/api/v1/acme-dns01/*`
- Change requests/workflows: `/api/v1/change-requests/*`
- DNS provider operations: `/api/v1/dns/*`
- Backup/restore/support: `/api/v1/backups/*`, `/api/v1/restores/*`, `/api/v1/support-bundles/*`
- Operations/deployments/topology: `/api/v1/ops/*`, `/api/v1/deployments/*`, `/api/v1/topology/*`
- Replication/TSIG/failover: `/api/v1/replication/*`, `/api/v1/tsig/*`, `/api/v1/failover/*`

RBAC roles:

| Role | Notes |
|---|---|
| Platform Admin | Wildcard administrative access. |
| DNS Admin | Broad DNS/workflow/node/topology/deployment/backup/ops access. |
| DNS Operator | Operational DNS access, request creation, plan/export/simulate surfaces; not direct apply. |
| Auditor | Broad read-only audit/ops/security/compliance visibility. |
| App Owner | Zone/record read and request read/write access. |

Version note:

- Root `VERSION` is `0.22.0-rc3`.
- Manager config has a fallback constant `0.22.0-rc1`, but it attempts to read the root `VERSION` file first when `HEXDNS_MANAGER_VERSION` is unset.

## Agent

Entrypoint: `services/agent/cmd/hexdns-agent/main.go`

Commands:

- `version`
- `run`
- `enroll`
- `poll-once`
- `render`
- `apply`
- `rollback`
- `cert-info`
- `cert-renew`
- `metrics`
- `diagnostics`
- `config-dump`
- `health`
- `preflight`

No-command and `run` modes in the B0012 current-worktree candidate supervise the local HTTP service plus continuous reconciliation. This map does not imply a production Agent image, signed inbox/fencing, or effective daemon activation proof.

Agent responsibilities:

- Enroll with Manager.
- Fetch desired state.
- Verify signatures when configured.
- Render PowerDNS/Unbound/dnsdist configuration.
- Validate staged configuration.
- Promote staged config only when apply is allowed.
- Run optional service validation/reload/restart commands.
- Run DNS probes.
- Enforce health gate and optional rollback.
- Report apply/health status to Manager.

Key defaults:

- Manager URL default: `https://manager.corp.internal:8443`
- Local listen address: `127.0.0.1:18080`
- `HEXDNS_AGENT_ALLOW_APPLY` is required for apply behavior.
- `HEXDNS_AGENT_ALLOW_SERVICE_RELOAD` and `HEXDNS_AGENT_ALLOW_SERVICE_RESTART` gate service mutation.
- Default service controller is `noop`.
- Health gate and DNS probes are enabled by default.

Version note:

- Agent source constant is `0.22.0-rc1`. This is stale relative to root `VERSION` and should be treated as a release hygiene issue.

## Frontend

Path: `hexdns-console`

Technology:

- React 19
- TanStack Router/Start/Query
- Vite
- Tailwind CSS v4
- Radix UI
- lucide-react
- Playwright

Important API-mode settings:

- `VITE_HEXDNS_API_MODE=api` or `VITE_HEXDNS_USE_MOCKS=false` switches from mock mode to Manager API mode.
- Default API base URL is `http://127.0.0.1:18080`.
- Mock mode is the default for local static/demo behavior.
- API-mode authentication uses the same-origin console BFF. The browser stores
  only the opaque short-lived `__Host-hexdns_session` cookie; Manager and
  Keycloak access/refresh/ID tokens remain in the server-side BFF session store.
  The browser API client sends same-origin credentials and never adds a bearer
  `Authorization` header. Mock mode may retain only the non-secret
  `hexdns.demoRole` convenience value; it must not mint or persist a real
  Manager/Keycloak token.
- API requests include `Accept`, `X-Request-ID`, and `Idempotency-Key` for
  configured mutations. Mutation requests also carry the BFF CSRF proof.

Main route surfaces:

- Overview
- DNS Operations
- Zones
- Zone detail
- Records search
- Workflows
- Change requests
- Request detail
- Fleet
- Nodes
- Node detail
- Topology
- Security & Compliance
- Security
- Integrations
- Audit
- Backup DR
- Backups
- Operations
- Release UAT
- DNSSEC
- Secure DNS
- Settings
- Notices
- Resolver
- Setup
- Login

Frontend test/evidence areas:

- `hexdns-console/e2e/fixtures/endpointMatrix.ts` defines route and mutation API contracts.
- `hexdns-console/e2e/fixtures/routes.ts` defines route coverage and role expectations.
- Existing docs report API-mode browser certification, network contract evidence, mock isolation, idempotency-key coverage for exposed mutations, and Chromium Playwright evidence.

Known frontend scope limits from docs:

- Some release/UAT/settings surfaces remain static or foundation-level.
- Production-grade enterprise login, multi-role server-auth flows, and full deep editors are not complete.
- Browser certification is documented for Chromium, not a full browser/device matrix.

## Docker And Deployment

Lab compose file: `deploy/lab/docker-compose.yml`

Core services:

| Service | Purpose | Exposed ports |
|---|---|---|
| `manager-db` | Manager PostgreSQL | `15432:5432` |
| `pdns-db` | PowerDNS PostgreSQL | `15433:5432` |
| `pdns-auth` | PowerDNS authoritative server/API | `5300:53`, `8081:8081` |
| `unbound` | Recursive resolver lab service | `5301:53` |
| `dnsdist` | DNS load balancer lab service | `5302:53`, `8083:8083` |
| `manager-migrate` | Manager DB migration job | no external port |
| `manager-api` | Manager API profile | `127.0.0.1:18080:8080` |

HA/lab profile services include primary and secondary PowerDNS, PostgreSQL, Unbound, and dnsdist services on alternate ports.

Lab Manager profile enables CORS for local frontend ports and can enable PowerDNS direct apply/workflow execution for lab validation. This is explicitly not a production default.

On-prem templates:

- `deploy/onprem/docker-compose.vm1-management.yml`
- `deploy/onprem/docker-compose.vm2-database.yml`
- `deploy/onprem/docker-compose.vm3-dns-data-plane.yml`
- `deploy/onprem/docker-compose.vm4-trust-ca.yml`

On-prem docs state these are templates/foundations, not a complete production installer or certified HA deployment.

## Make Targets And Validation Surfaces

Important top-level targets:

- `make test`
- `make lint`
- `make build-manager`
- `make build-agent`
- `make security-scan`
- `make compliance-evidence`
- `make e2e-all`
- `make lab-e2e-smoke`
- `make lab-e2e-full-contract`
- `make rc-validate`
- `make rc-bundle`
- `make rc-demo-smoke`
- `make fullstack-smoke`

Lab and release scripts cover:

- Manager API smoke checks.
- PowerDNS provider checks.
- Workflow and rollback checks.
- Agent enrollment, signed desired state, health-gated apply, service reload dry-run, diagnostics.
- Backup/restore/support bundle checks.
- HA topology, replication, TSIG, failover, DNSSEC, secure DNS, deployment plan checks.
- Airgap bundle and offline installer dry-run flows.

## Product Name And Rename Impact

Current source naming is consistently HexDNS-oriented:

- Go commands: `hexdns-manager`, `hexdns-agent`
- Frontend directory/package: `hexdns-console`
- Environment variables: `HEXDNS_*`
- Docker resources, generated bundles, dashboards, docs, and scripts use HexDNS names.

Scoped source scan result:

- `HexDNS`, `Hexdns`, and `hexdns`: no source matches found outside the workspace path.
- `HexDNS` and related names: hundreds of source/documentation matches.

Rename risk:

- A broad rename would affect command names, package metadata, frontend package paths, env vars, compose services, dashboards, generated bundle conventions, docs, tests, and release artifacts.
- Backward-compatible env aliases and migration notes are likely needed if the product is renamed from HexDNS Airgap to HexDNS.

## Release Hygiene Findings

Issues found during mapping:

- Product name mismatch: target objective says HexDNS, source/docs say HexDNS Airgap.
- Version mismatch: agent version constant is stale at `0.22.0-rc1`.
- Manager fallback constant is stale at `0.22.0-rc1`, though normal root-version discovery should report `0.22.0-rc3`.
- Production maturity remains bounded by disabled-by-default destructive operations and missing production evidence.

## Working Tree Note

At the time this map was created, `docs/cloud-name-service-readiness-report.md` was already untracked before goal-mode edits. This map does not depend on or modify that file.

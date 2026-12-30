# Implementation Inventory For Slices 19-25

Date: 2026-06-10
Version: 0.22.0-rc1

This inventory records files and public surfaces verified during the Slice 19-25 audit. It is not a design document; it is an evidence index.

## APIs Implemented Or Advertised

### Slice 19

- Identity provider APIs:
  - `GET /api/v1/security/identity/providers`
  - `POST /api/v1/security/identity/providers`
  - `POST /api/v1/security/identity/providers/{id}/test`
  - `POST /api/v1/security/identity/group-mapping/validate`
- Audit export/anchor APIs:
  - `POST /api/v1/audit/export`
  - `POST /api/v1/audit/anchor`
  - `GET /api/v1/audit/anchors`
- Compliance/security APIs include identity/MFA/backup encryption status.

### Slice 20

- DNSSEC APIs:
  - `GET /api/v1/zones/{id}/dnssec`
  - `POST /api/v1/zones/{id}/dnssec/plan`
  - `POST /api/v1/zones/{id}/dnssec/enable`
  - `POST /api/v1/zones/{id}/dnssec/disable`
  - `POST /api/v1/zones/{id}/dnssec/validate`
  - `GET /api/v1/zones/{id}/dnssec/trust-anchor`

### Slice 21

- Secure DNS APIs:
  - `GET /api/v1/secure-dns/policies`
  - `POST /api/v1/secure-dns/policies`
  - `GET /api/v1/secure-dns/listeners`
  - `POST /api/v1/secure-dns/listeners`
  - `POST /api/v1/secure-dns/listeners/{id}/validate`
  - `GET /api/v1/secure-dns/status`

### Slice 22-25

- OpenAPI contract and fixtures cover auth, ops, zones, records, workflows, nodes, topology, replication, TSIG custody, backup, support bundle, audit, compliance, observability, DNSSEC, and secure DNS.
- Frontend API integration uses the Manager API in API mode with mock mode retained.

## Migrations Added

- `008_observability_ops.sql`
- `009_service_health_gated_apply.sql`
- `010_ha_multisite_topology.sql`
- `011_tsig_zone_transfer_replication.sql`
- `012_ha_security_ops_hardening.sql`
- `013_production_ha_deployment_validation.sql`
- `014_security_hardening_compliance.sql`
- `015_enterprise_identity_audit_backup_encryption.sql`
- `016_dnssec_internal_zones.sql`
- `017_dnssec_status_constraint.sql`
- `018_secure_dns_transports.sql`

## Manager Packages And Files

- Identity/audit anchor:
  - `services/manager-api/internal/api/identity_audit.go`
- Security/compliance:
  - `services/manager-api/internal/api/security.go`
  - `services/manager-api/internal/security/`
- Backup encryption:
  - `services/manager-api/internal/backup/backup.go`
  - `services/manager-api/internal/secrets/`
- DNSSEC:
  - `services/manager-api/internal/api/dnssec.go`
  - `services/manager-api/internal/models/dnssec.go`
  - `services/manager-api/internal/store/dnssec_postgres.go`
  - `services/manager-api/internal/store/dnssec_seed.go`
- Secure DNS:
  - `services/manager-api/internal/api/secure_dns.go`
  - `services/manager-api/internal/models/secure_dns.go`
  - `services/manager-api/internal/store/secure_dns_postgres.go`
  - `services/manager-api/internal/store/secure_dns_seed.go`
- Deployment/topology/replication support:
  - `services/manager-api/internal/api/deployment.go`
  - `services/manager-api/internal/api/topology.go`
  - `services/manager-api/internal/deployment/`
  - `services/manager-api/internal/topology/`
  - `services/manager-api/internal/replication/`
- Observability:
  - `services/manager-api/internal/api/ops.go`
  - `services/manager-api/internal/observability/`
- OpenAPI:
  - `services/manager-api/openapi/openapi.yaml`
  - `services/manager-api/internal/api/openapi_contract_test.go`

## Agent Packages And Files

- Version command and CLI:
  - `services/agent/cmd/hexdns-agent/main.go`
- Config and rendering:
  - `services/agent/internal/config/`
  - `services/agent/internal/renderer/`
- Apply validation and diagnostics:
  - `services/agent/internal/apply/validate.go`
  - `services/agent/internal/diagnostics/`
- DNS probes and service control:
  - `services/agent/internal/dnsprobe/`
  - `services/agent/internal/service/`

## Frontend Integration Files

These are part of Slice 24 and were verified, not edited, during this audit:

- `hexdns-console/.env.example`
- `hexdns-console/src/lib/api/client.ts`
- `hexdns-console/src/lib/api/config.ts`
- `hexdns-console/src/lib/api/auth.tsx`
- `hexdns-console/src/lib/api/queries.ts`
- `hexdns-console/src/components/app/ApiState.tsx`
- New integrated routes:
  - `_app.backup-dr.tsx`
  - `_app.dns-ops.tsx`
  - `_app.fleet.tsx`
  - `_app.ops.tsx`
  - `_app.security-compliance.tsx`
  - `_app.topology.tsx`
  - `_app.workflows.tsx`

## Make Targets Verified

The full `make rc-validate` run exercised these target groups:

- Core: `fmt`, `test`, `lint`, `build-manager`, `build-agent`
- Frontend: `frontend-build`, `frontend-lint`, `fullstack-smoke`
- API contract/release: `frontend-contract-fixtures`, `api-contract-smoke`, `airgap-bundle-smoke`, `offline-bundle`, `verify-offline-bundle`, `rc-bundle`, `rc-demo-smoke`
- DNS/lab: `lab-up`, `lab-dns-smoke`, `lab-workflow-smoke`, `lab-rollback-smoke`
- Agent: `lab-agent-smoke`, `lab-agent-secure-smoke`, `lab-service-health-smoke`
- Backup/restore/support: `backup-smoke`, `restore-plan-smoke`, `support-bundle-smoke`
- Observability/acceptance: `metrics-smoke`, `observability-smoke`, `acceptance-smoke`, `lab-acceptance-smoke`, `installer-acceptance-smoke`
- Security: `security-hardening-smoke`, `audit-integrity-smoke`, `compliance-smoke`, `identity-smoke`, `audit-anchor-smoke`, `encrypted-backup-smoke`
- HA: `lab-ha-smoke`, `lab-zone-replication-smoke`, `lab-tsig-transfer-smoke`, `lab-failover-smoke`, `lab-ixfr-smoke`
- DNSSEC/secure DNS: `lab-dnssec-smoke`, `lab-secure-dns-smoke`
- Deployment: `lab-production-ha-validation-smoke`, `lab-deployment-plan-smoke`, `lab-ha-runbook-smoke`, `installer-ha-plan-smoke`, `installer-ha-upgrade-plan-smoke`, `installer-ha-rollback-plan-smoke`, `installer-ha-acceptance-smoke`
- Scans: `secret-scan`, `bundle-secret-scan`, `support-secret-scan`

`make frontend-api-smoke` was run separately and passed after escalation. It skipped authenticated endpoint checks because `HEXDNS_SMOKE_TOKEN` was not set; `fullstack-smoke` covered authenticated endpoint checks.

## Smoke Scripts Added Or Present

- `scripts/dev/identity-smoke.sh`
- `scripts/dev/audit-anchor-smoke.sh`
- `scripts/dev/encrypted-backup-smoke.sh`
- `scripts/dev/lab-dnssec-smoke.sh`
- `scripts/dev/lab-secure-dns-smoke.sh`
- `scripts/dev/frontend-api-smoke.sh`
- `scripts/dev/fullstack-smoke.sh`
- `scripts/release/api-contract-smoke.sh`
- `scripts/release/frontend-contract-fixtures.py`
- `scripts/release/rc-validate.sh`
- `scripts/release/create-rc-bundle.sh`
- `scripts/release/rc-demo-smoke.sh`

## Docs Added Or Present

- ADRs:
  - `docs/adr/0017-enterprise-identity-audit-backup-encryption.md`
  - `docs/adr/0018-dnssec-internal-zones.md`
  - `docs/adr/0019-secure-dns-transports.md`
- Operations docs:
  - `docs/operations/IDENTITY_INTEGRATION.md`
  - `docs/operations/BACKUP_ENCRYPTION.md`
  - `docs/operations/AUDIT_EXPORT_ANCHORING.md`
  - `docs/operations/DNSSEC.md`
  - `docs/operations/SECURE_DNS_TRANSPORTS.md`
- Frontend readiness docs:
  - `docs/frontend/FRONTEND_INTEGRATION_AUDIT.md`
  - `docs/frontend/API_PAGE_MAPPING.md`
  - `docs/frontend/MISSING_UI_GAPS.md`
  - `docs/frontend/INTEGRATION_TASKS.md`
- Release docs:
  - `docs/release/RELEASE_CHECKLIST.md`
  - `docs/release/API_CONTRACT_FOR_FRONTEND.md`
  - `docs/release/KNOWN_LIMITATIONS.md`
  - `docs/release/SHIP_READINESS_MATRIX.md`
  - `docs/release/FINAL_RC_REPORT.md`
  - `docs/release/UAT_GUIDE.md`
  - `docs/release/OPERATOR_QUICKSTART.md`
  - `docs/release/DEMO_SCRIPT.md`
  - `docs/release/CLIENT_DEPLOYMENT_SUMMARY.md`

## Generated Artifacts Ignored

Verified through final `git status --short --` checks:

- `.hexdns-airgap-bundles/`
- `.hexdns-airgap-work/`
- `.hexdns-rc-bundles/`
- `.hexdns-support/`
- `hexdns-console/dist/`

## Release Artifact Evidence

- RC bundle path created by `make rc-bundle`: `.hexdns-rc-bundles/hexdns-airgap-0.22.0-rc1`
- Offline bundle path created during validation: `.hexdns-airgap-bundles/hexdns-airgap-de9a88b`
- Bundle verification: checksum validation PASS, secret scan PASS, signature disabled/checksum-only PASS

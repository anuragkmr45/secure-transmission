# HexDNS Feature Maturity Matrix

Date: 2026-07-08
Repository: `/Users/anuragkumar/Desktop/hexdns`
Branch: `main`
Version: `0.22.0-rc3`

## Status Legend

- `DONE`: implemented for its stated scope.
- `PARTIAL`: meaningful implementation exists, but important workflows or edge cases remain.
- `FOUNDATION_ONLY`: schema/API/docs/foundational code exist, but production behavior is not proven.
- `MOCK_ONLY`: available only in mock/demo mode.
- `LAB_ONLY`: proven or intended only in the Docker lab.
- `DRY_RUN_ONLY`: plans/simulations exist, execution is not enabled or certified.
- `UAT_READY`: suitable for internal UAT/demo with documented limitations.
- `PRODUCTION_READY`: production GA evidence exists.
- `PRODUCTION_GAP`: blocks production readiness.
- `MISSING`: not implemented.
- `BLOCKED`: cannot be evaluated without external decision or environment.

No feature in this matrix is classified as `PRODUCTION_READY` because the repository documentation and evidence repeatedly state internal UAT/demo readiness, not production GA readiness.

## Matrix

| # | Feature | Current status | Evidence files | Tests/smokes | Gap | Next fix |
|---:|---|---|---|---|---|---|
| 1 | Product naming/branding as HexDNS | `PRODUCTION_GAP` | `docs/release/GOAL_MODE_DOCS_INVENTORY.md`, `docs/release/GOAL_MODE_CODEBASE_MAP.md` | `rg -n "HexDNS|HexDNS|HexDNS|HexDNS|Hexdns|hexdns"` | Source/docs/UI/scripts are still HexDNS-branded. | Execute staged rename plan from `HEXDNS_RENAME_IMPACT_REPORT.md`; start with user-visible docs/UI while preserving compatibility. |
| 2 | Admin Console | `UAT_READY` | `docs/frontend/FINAL_FRONTEND_RUNTIME_CERTIFICATION.md`, `hexdns-console/src/routes` | `make frontend-build`, `make e2e-all` | Production auth/device/browser matrix incomplete. | Broaden browser/device coverage and server-backed role journey tests. |
| 3 | Frontend API mode | `UAT_READY` | `docs/frontend/CLIENT_SIDE_API_E2E_CERTIFICATION.md`, `docs/frontend/PLAYWRIGHT_NETWORK_EVIDENCE.md` | `make e2e-api-contract`, `make lab-e2e-full-contract` | Needs repeated final validation after rename/fixes. | Keep API/mock separation strict and rerun full contract suite. |
| 4 | Frontend mock mode | `DONE` | `hexdns-console/src/lib/api/config.ts`, `docs/frontend/PLAYWRIGHT_NETWORK_EVIDENCE.md` | `make e2e-mock-contract` | Mock content must not drift from API contracts. | Keep endpoint fixtures and mock data in parity checks. |
| 5 | Frontend role gating | `UAT_READY` | `docs/frontend/FEATURE_ROLE_API_COVERAGE_MATRIX.md`, `hexdns-console/src/lib/role.tsx` | `make e2e-role-matrix`, `make e2e-roles` | UI role gates are not a substitute for backend RBAC. | Add deeper server-auth role journeys for real users. |
| 6 | Playwright E2E | `UAT_READY` | `docs/frontend/PLAYWRIGHT_E2E_RESULTS.md`, `hexdns-console/e2e` | `make e2e-all`, `make e2e-full-contract` | Chromium-centered evidence; lab suite must be rerun in current environment. | Run final suite and archive concise evidence. |
| 7 | Manager API | `UAT_READY` | `services/manager-api/internal/api`, `services/manager-api/openapi/openapi.yaml` | `make test-manager`, `make api-contract-smoke`, `make fullstack-smoke` | Production HA/security/perf paths not GA certified. | Keep guards on; close production gaps feature by feature. |
| 8 | Auth/session/API tokens | `PARTIAL` | `services/manager-api/internal/auth`, `docs/operations/API_TOKEN_POLICY.md` | `make test-manager`, `make security-hardening-smoke` | Enterprise identity/MFA lifecycle incomplete. | Harden token rotation/revocation evidence and add enterprise identity runtime. |
| 9 | RBAC | `UAT_READY` | `services/manager-api/internal/rbac/rbac.go`, `docs/product/REQUIREMENTS_TRACEABILITY_MATRIX.md` | `make test-manager`, `make e2e-role-matrix` | Needs more real-backend negative-path coverage. | Add API-level permission denial tests for high-risk actions. |
| 10 | Audit log | `UAT_READY` | `services/manager-api/internal/audit`, `docs/operations/AUDIT_INTEGRITY.md` | `make audit-integrity-smoke`, `make test-manager` | Retention/export policy needs production tuning. | Add retention configuration and audit export acceptance gates. |
| 11 | Audit integrity | `UAT_READY` | `docs/operations/AUDIT_INTEGRITY.md`, migration `002_audit_hash_chain.sql` | `make audit-integrity-smoke` | External anchoring/custody still foundation-level. | Prove anchor custody and failure recovery process. |
| 12 | DNS zones | `UAT_READY` | `services/manager-api/internal/dns`, `docs/release/API_CONTRACT_FOR_FRONTEND.md` | `make lab-dns-smoke`, `make e2e-api-contract` | Production authoritative deployment not certified. | Add production-like zone lifecycle run with HA topology. |
| 13 | DNS records | `UAT_READY` | `services/manager-api/internal/dns`, `hexdns-console/e2e/fixtures/endpointMatrix.ts` | `make lab-dns-smoke`, `make e2e-mutation-contract` | Needs scale and rollback evidence. | Add record bulk/scale and rollback acceptance tests. |
| 14 | Record validation | `DONE` | `services/manager-api/internal/validation`, `hexdns-console/src/lib/api/validators.ts` | `make test-manager`, `make frontend-lint` | Production policy edge cases need sign-off. | Add policy decision log for allowed record types and constraints. |
| 15 | Change workflow | `UAT_READY` | `services/manager-api/internal/workflow`, `docs/adr/0004-change-workflow-diff-risk-approval.md` | `make lab-workflow-smoke`, `make e2e-mutation-contract` | Execution is guarded and lab-scoped. | Keep default disabled; certify controlled production execution later. |
| 16 | Risk scoring | `UAT_READY` | `services/manager-api/internal/workflow`, `docs/adr/0004-change-workflow-diff-risk-approval.md` | `make test-manager`, `make lab-workflow-smoke` | Risk policy needs production calibration. | Add operator-tunable risk policy and approval evidence. |
| 17 | Approval quorum | `PARTIAL` | `docs/adr/0005-workflow-hardening-rollback-scheduling-quorum.md`, `services/manager-api/internal/workflow` | `make lab-workflow-smoke` | Needs stronger multi-actor production evidence. | Add real-user quorum tests and audit assertions. |
| 18 | Execution | `LAB_ONLY` | `docs/IMPLEMENTATION_CONTEXT.md`, `deploy/lab/docker-compose.yml` | `make lab-workflow-smoke` | Disabled by default; production direct execution not certified. | Build production execution gate with explicit policy and rollback proof. |
| 19 | Rollback | `LAB_ONLY` | `docs/adr/0005-workflow-hardening-rollback-scheduling-quorum.md`, `services/manager-api/internal/workflow` | `make lab-rollback-smoke` | Production rollback is not certified. | Add production-like rollback rehearsal and operator runbook acceptance. |
| 20 | PowerDNS provider | `LAB_ONLY` | `services/manager-api/internal/dns/powerdns.go`, `deploy/lab/docker-compose.yml` | `make lab-dns-smoke`, `make fullstack-smoke` | Production PowerDNS deployment hardening incomplete. | Certify provider with HA, auth, TLS, backup and failure scenarios. |
| 21 | Unbound resolver | `LAB_ONLY` | `deploy/lab/docker-compose.yml`, `services/agent/internal/renderer` | `make lab-dns-smoke`, `make lab-service-health-smoke` | Production resolver lifecycle not certified. | Prove rendered config, reload, failure and rollback in lab-to-prod profile. |
| 22 | dnsdist edge | `LAB_ONLY` | `deploy/lab/docker-compose.yml`, `services/agent/internal/renderer` | `make lab-ha-smoke`, `make lab-service-health-smoke` | Production edge/load-balancing behavior not certified. | Add dnsdist HA/failover and secure transport acceptance gates. |
| 23 | Strict external recursion refusal | `LAB_ONLY` | `deploy/lab/README.md`, `docs/operations/LAN_LAB_DNS_WORKFLOW.md` | `make lab-dns-smoke` | Needs final production policy and regression proof. | Add explicit regression asserting external recursion remains blocked. |
| 24 | Node agent enrollment | `UAT_READY` | `services/agent/internal/enrollment`, `docs/adr/0006-node-agent-enrollment-desired-state-safe-apply.md` | `make lab-agent-smoke`, `make lab-agent-secure-smoke` | Production cert lifecycle and rotation not complete. | Add cert renewal/rotation UAT and production runbook gates. |
| 25 | Desired state | `UAT_READY` | `services/manager-api/internal/store`, `services/agent/internal/state` | `make lab-agent-smoke` | Production apply remains guarded. | Prove desired-state diff/apply/rollback in a controlled production profile. |
| 26 | Signed desired state | `UAT_READY` | `services/manager-api/internal/signing`, `services/agent/internal/signing` | `make lab-agent-secure-smoke` | Key custody and rotation are production gaps. | Add KMS/HSM-backed signing plan and rotation tests. |
| 27 | Agent health gate | `UAT_READY` | `services/agent/internal/health`, `docs/adr/0007-agent-security-signed-state-health-gated-apply.md` | `make lab-service-health-smoke` | Production failure-mode matrix incomplete. | Add fault injection for service failure, DNS probe failure, and rollback. |
| 28 | Last-known-good rollback | `LAB_ONLY` | `services/agent/internal/apply`, `docs/adr/0007-agent-security-signed-state-health-gated-apply.md` | `make lab-service-health-smoke` | Needs production service-controller proof. | Run rollback with real service controller in HA lab. |
| 29 | Service reload/controller | `DRY_RUN_ONLY` | `services/agent/internal/service`, `docs/adr/0011-agent-service-reload-health-probes.md` | `make lab-service-health-smoke` | Default controller is noop; production reload disabled. | Certify service reload/restart commands per supported distro/container profile. |
| 30 | HA topology | `FOUNDATION_ONLY` | `services/manager-api/internal/topology`, `docs/operations/HA_TOPOLOGY.md` | `make lab-ha-smoke`, `make lab-production-ha-validation-smoke` | Topology apply is disabled by default and production HA is not certified. | Implement staged HA apply certification with rollback and drift checks. |
| 31 | TSIG keys | `LAB_ONLY` | `docs/operations/TSIG_KEY_MANAGEMENT.md`, migration `011_tsig_key_management.sql` | `make lab-tsig-transfer-smoke` | Production key lifecycle/custody incomplete. | Add custody, rotation, escrow, and audit gates. |
| 32 | TSIG encryption/custody | `PRODUCTION_GAP` | `docs/operations/SECRET_CUSTODY.md`, `docs/operations/TSIG_KEY_MANAGEMENT.md` | `make encrypted-backup-smoke`, `make secret-scan` | File/dev custody is not KMS/HSM-grade production custody. | Define and implement production secret backend and recovery ceremony. |
| 33 | AXFR | `LAB_ONLY` | `docs/operations/ZONE_TRANSFER_VALIDATION.md` | `make lab-tsig-transfer-smoke`, `make lab-zone-replication-smoke` | Production transfer across real sites not proven. | Run AXFR with production-like site topology and monitoring. |
| 34 | IXFR | `FOUNDATION_ONLY` | `docs/operations/ZONE_TRANSFER_VALIDATION.md` | `make lab-ixfr-smoke` | Docs require honesty if IXFR cannot be observed. | Prove IXFR packet/serial behavior or mark unsupported. |
| 35 | Replication SLO | `FOUNDATION_ONLY` | `docs/operations/REPLICATION_SLO.md` | `make lab-zone-replication-smoke` | SLO enforcement/alerting not production proven. | Add SLO metrics, alerts, and failure budget report. |
| 36 | Failover | `LAB_ONLY` | `docs/operations/FAILOVER_RUNBOOK.md` | `make lab-failover-smoke`, `make lab-ha-runbook-smoke` | Production failover execution and recovery not certified. | Run controlled failover drill with measurable RTO/RPO. |
| 37 | DNSSEC | `FOUNDATION_ONLY` | `docs/operations/DNSSEC.md`, migration `016_dnssec.sql` | `make lab-dnssec-smoke`, `make e2e-api-contract` | Production signing, KSK/ZSK rollover, DS process not complete. | Implement signing ceremony, rollover tests, and outage rollback plan. |
| 38 | Secure DNS DoT/DoH/DoQ | `FOUNDATION_ONLY` | `docs/operations/SECURE_DNS_TRANSPORTS.md`, migration `017_secure_dns_transports.sql` | `make lab-secure-dns-smoke` | DoT/DoH not live-production proven; DoQ unsupported/undecided. | Certify DoT/DoH listeners and explicitly decide DoQ scope. |
| 39 | Backup | `UAT_READY` | `docs/operations/BACKUP_ENCRYPTION.md`, `services/manager-api/internal/backup` | `make backup-smoke` | Production retention/offsite/custody policy incomplete. | Add production backup policy and restore drill gates. |
| 40 | Encrypted backup | `FOUNDATION_ONLY` | `docs/operations/BACKUP_ENCRYPTION.md`, migration `015_audit_backup_encryption.sql` | `make encrypted-backup-smoke` | KMS/HSM, key rotation, encrypted restore not complete. | Add key lifecycle, rotation and lost-key recovery procedures. |
| 41 | Restore planning/rehearsal | `UAT_READY` | `docs/adr/0008-backup-restore-support-airgap-artifacts.md`, `services/manager-api/internal/backup` | `make restore-plan-smoke` | Rehearsal is not database restore execution. | Keep restore evidence linked to actual restore execution work. |
| 42 | Restore execution | `PRODUCTION_GAP` | `docs/IMPLEMENTATION_CONTEXT.md`, `docs/release/KNOWN_LIMITATIONS.md` | `make restore-plan-smoke` | Database restore execution disabled by default and not certified. | Build isolated restore with PITR, recovery epoch, reconciliation, rollback and audit. |
| 43 | Support bundle | `UAT_READY` | `docs/adr/0008-backup-restore-support-airgap-artifacts.md`, `docs/operations/DIAGNOSTICS.md` | `make support-bundle-smoke`, `make support-secret-scan` | Redaction and payload policy need production sign-off. | Expand redaction tests and bundle manifest review. |
| 44 | Offline bundle | `UAT_READY` | `scripts/airgap/README.md`, `docs/adr/0009-offline-installer-bundle-signing-dr.md` | `make offline-bundle`, `make verify-offline-bundle`, `make rc-bundle` | Legal/SBOM/signing release process not complete. | Add final SBOM/license/vuln attestation and signing custody. |
| 45 | Installer dry-run | `UAT_READY` | `scripts/airgap/README.md`, `deploy/onprem/README.md` | `make installer-dry-run-smoke`, `make installer-preflight-smoke` | Dry-run only. | Convert dry-run steps into a certified production installer workflow. |
| 46 | Production installer execution | `PRODUCTION_GAP` | `docs/ga/PRODUCTION_GA_REQUIREMENTS_HexDNS_Airgap.md`, `deploy/onprem/README.md` | `make installer-acceptance-smoke` | Full production installer execution is not implemented/certified. | Deliver installation, upgrade, rollback, validation, and uninstall flows. |
| 47 | Production upgrade/rollback | `PRODUCTION_GAP` | `docs/operations/HA_UPGRADE_RUNBOOK.md`, `docs/release/PRODUCTION_GAP_REGISTER.md` | `make installer-ha-upgrade-plan-smoke`, `make installer-ha-rollback-plan-smoke` | Plan/simulation exists; production execution proof is missing. | Add blue/green or rolling upgrade drill with rollback acceptance. |
| 48 | Observability | `UAT_READY` | `docs/operations/OBSERVABILITY.md`, `deploy/observability` | `make observability-smoke`, `make metrics-smoke` | Production dashboard/alert ownership and SLOs incomplete. | Add production alert routing, runbooks, and SLO review. |
| 49 | Metrics | `UAT_READY` | `services/manager-api/internal/observability`, `deploy/observability/prometheus` | `make metrics-smoke` | Cardinality/security review needed. | Review labels for secrets/cardinality and add regression tests. |
| 50 | Alerts | `FOUNDATION_ONLY` | `deploy/observability/prometheus/alerts.yml`, `docs/operations/ALERTS.md` | `make observability-smoke` | Alert routing and incident response not production-proven. | Add notification integration and alert fire/recover drills. |
| 51 | Diagnostics | `UAT_READY` | `docs/operations/DIAGNOSTICS.md`, `services/agent/internal/diagnostics` | `make support-bundle-smoke`, `make lab-agent-smoke` | Production redaction/completeness needs sign-off. | Expand diagnostics manifest and redaction verification. |
| 52 | Acceptance checks | `UAT_READY` | `docs/operations/ACCEPTANCE_CHECKS.md`, `services/manager-api/internal/api` | `make acceptance-smoke`, `make lab-acceptance-smoke` | Production acceptance pack incomplete. | Add production acceptance bundle with sign-off checklist. |
| 53 | Enterprise identity LDAP/OIDC/MFA | `FOUNDATION_ONLY` | `docs/operations/IDENTITY_INTEGRATION.md`, migration `014_enterprise_identity.sql` | `make identity-smoke` | Runtime enterprise auth and MFA are not production complete. | Implement provider-backed login, group sync, MFA policy, and outage fallback. |
| 54 | Compliance summary | `UAT_READY` | `docs/operations/COMPLIANCE_REPORTING.md`, `services/manager-api/internal/security` | `make compliance-smoke`, `make compliance-evidence` | Needs control mapping and auditor-ready evidence retention. | Map controls to evidence and add signed report export. |
| 55 | Secret scanning | `UAT_READY` | `scripts/security`, `Makefile` | `make secret-scan`, `make bundle-secret-scan`, `make support-secret-scan` | Must be rerun after every release artifact generation. | Keep scans in final release gate and CI. |
| 56 | SBOM/license/legal readiness | `PRODUCTION_GAP` | `licenses`, `docs/release/PRODUCTION_GAP_REGISTER.md`, `docs/ga/PRODUCTION_GA_REQUIREMENTS_HexDNS_Airgap.md` | `make rc-validate`, `make bundle-secret-scan` | Legal-complete SBOM/license/vulnerability attestation missing. | Add SBOM generation, license review, vuln gate and sign-off owner. |
| 57 | Performance/scale | `PRODUCTION_GAP` | `docs/technical/NFR_HexDNS_Airgap.md`, `docs/release/PRODUCTION_GAP_REGISTER.md` | none found as production scale suite | No load/soak/scale evidence. | Add DNS/API/frontend load, soak, and capacity tests with target SLOs. |
| 58 | Chaos testing | `PRODUCTION_GAP` | `docs/release/PRODUCTION_GAP_REGISTER.md`, `docs/ga/PRODUCTION_GA_REQUIREMENTS_HexDNS_Airgap.md` | limited lab failover smokes | No systematic chaos/fault campaign. | Add container/node/network fault suite and recovery assertions. |
| 59 | Production GA readiness | `PRODUCTION_GAP` | `docs/ga/PRODUCTION_GA_REQUIREMENTS_HexDNS_Airgap.md`, `docs/release/UAT_VS_PRODUCTION_READINESS.md` | final validation suite | Multiple documented GA blockers remain. | Work through `HEXDNS_NEXT_PRODUCTION_SLICES.md` before claiming GA. |
| 60 | UAT readiness | `UAT_READY` | `docs/release/UAT_READINESS_ASSESSMENT.md`, `docs/release/FINAL_RC_REPORT.md` | `make rc-validate`, `make e2e-all`, `make lab-e2e-full-contract` | UAT limitations must be disclosed. | Run current baseline/final suite and update UAT checklist with exact commands. |

## Immediate Priorities

1. Run baseline validation and record pass/fail evidence in `GOAL_MODE_BASELINE_TEST_RESULTS.md`.
2. Complete rename impact report before changing source paths, env vars, binary names, or API paths.
3. Fix stale version constants if tests show version drift, because that is a small release hygiene issue.
4. Keep dangerous operations guarded by default while improving lab/prod evidence.
5. Convert large production blockers into concrete next slices rather than half-implementing unsafe behavior.

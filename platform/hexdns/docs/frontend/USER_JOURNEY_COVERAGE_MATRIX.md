# User Journey Coverage Matrix

Date: 2026-06-16

2026-07-08 update: HexDNS goal-mode rerun passed `make e2e-all` with 75 tests, `make lab-e2e-smoke`, `make lab-e2e-full-contract`, and `make rc-validate`. The DNS operations journey was corrected to assert the zone created by the test rather than assuming seeded Manager UI data.

Status update: `make e2e-all` now passes all 75 tests through a lab-controlled runner, and `make lab-e2e-smoke` passes. No user journey waiver is active.

| Journey | Role | Pages | APIs / Data Source | Test File | Status |
|---|---|---|---|---|---|
| API login, session refresh, logout | Platform Admin | `/login`, `/overview` | `/api/v1/auth/bootstrap`, `/api/v1/auth/login`, `/api/v1/auth/me`, `/api/v1/auth/logout` | `00-login-api.spec.ts` | PASS |
| Protected-route redirect | Anonymous | `/overview`, `/login` | AuthProvider route guard | `00-login-api.spec.ts` | PASS |
| API route smoke | Platform Admin | Overview, DNS, records, workflows, requests, fleet, nodes, topology, security, audit, backup, ops, release, DNSSEC, secure DNS, settings | Manager API hooks with mock fallback where documented | `01-route-smoke-api.spec.ts` | PASS |
| Zone form and created zone search | Platform Admin / DNS Admin | `/zones` | `/api/v1/zones`, created Manager zone | `02-dns-operations.spec.ts` | PASS |
| Record search and zone detail | Platform Admin / DNS Admin | `/records/search`, `/zones/:id` | `/api/v1/records/search`, `/api/v1/zones/{id}/records` | `02-dns-operations.spec.ts` | PASS |
| Change request creation | Platform Admin / DNS Admin | `/workflows` | `/api/v1/change-requests` | `03-workflow-lifecycle.spec.ts` | PASS |
| Execute/rollback guard visibility | Platform Admin / DNS Admin | `/workflows`, `/requests/:id` | Workflow state and safety defaults | `03-workflow-lifecycle.spec.ts` | PASS |
| Role sidebar visibility | All five roles | `/overview` and sidebar sections | Mock role context | `04-role-visibility.spec.ts` | PASS |
| Restricted-route forbidden state | App Owner | `/topology` | Frontend role route guard | `04-role-visibility.spec.ts` | PASS |
| High-risk action gating | Auditor | `/backup-dr` | Frontend role action visibility | `04-role-visibility.spec.ts` | PASS |
| Fleet health and enrollment visibility | Platform Admin | `/fleet` | `/api/v1/nodes`, enrollment action surface | `05-node-fleet.spec.ts` | PASS |
| Node list and detail | Platform Admin | `/nodes`, `/nodes/:id` | `/api/v1/nodes`, `/api/v1/nodes/{id}/health` | `05-node-fleet.spec.ts` | PASS |
| HA topology, replication, TSIG redaction | Platform Admin | `/topology` | Topology health, replication, TSIG custody summaries | `06-topology-ha.spec.ts` | PASS |
| Security/compliance summary | Platform Admin | `/security-compliance` | Compliance, audit integrity, identity/break-glass foundations | `07-security-audit.spec.ts` | PASS |
| Audit export/anchor surface | Platform Admin | `/audit` | Audit event/export/anchor APIs | `07-security-audit.spec.ts` | PASS |
| Backup/DR/support actions | Platform Admin | `/backup-dr` | Backup, restore plan, support bundle APIs | `08-backup-dr.spec.ts` | PASS |
| Backup snapshot/encryption state | Platform Admin / Auditor | `/backups` | `/api/v1/backups` | `08-backup-dr.spec.ts` | PASS |
| Ops metrics/alerts/acceptance | Platform Admin | `/ops` | Ops status, metrics summary, alerts, acceptance run | `09-observability-release.spec.ts` | PASS |
| Release/UAT readiness | Platform Admin | `/release-uat` | Release/UAT status content | `09-observability-release.spec.ts` | PASS |
| DNSSEC foundation | Platform Admin / DNS Admin | `/dnssec` | DNSSEC status/trust-anchor/validation foundation | `10-foundation-pages.spec.ts` | PASS |
| Secure DNS foundation | Platform Admin / DNS Admin | `/secure-dns` | Secure DNS status/listener validation foundation | `10-foundation-pages.spec.ts` | PASS |
| Enterprise integrations foundation | Platform Admin | `/integrations` | Identity provider/MFA disabled foundation | `10-foundation-pages.spec.ts` | PASS |
| Mock-mode login and role switching | Demo roles | `/login`, `/overview` | Mock data only | `11-mock-mode.spec.ts` | PASS |
| Mock badges do not claim API data | Platform Admin | `/overview` | Mock-mode SourceBadge behavior | `11-mock-mode.spec.ts` | PASS |
| Rendered UI secret exposure scan | Platform Admin | Overview, topology, security, backup, DNSSEC, secure DNS | Rendered body text scan | `12-no-secret-exposure.spec.ts` | PASS |
| Hard API-mode page network contract | Platform Admin | All API-backed main routes | Browser-observed `/api/v1/...` calls from `endpointMatrix.ts` | `page-api-contract.spec.ts` | PASS |
| Hard API-mode mutation contract | Platform Admin | Zones, workflows, backup/DR, audit, security, ops, topology, DNSSEC, secure DNS | Browser-observed POSTs and `Idempotency-Key` checks | `mutation-api-contract.spec.ts` | PASS |
| API/mock mode boundary | Platform Admin / mock actor | `/login`, `/overview`, core pages | API mode rejects silent mock source; mock mode sends no `/api/v1` calls | `api-mode-hard-fail.spec.ts`, `mock-mode-contract.spec.ts` | PASS |
| Route crawler | Platform Admin | Certified route list | Authenticated browser navigation; no crash/error boundary | `route-crawler.spec.ts` | PASS |

## Manual/UAT Coverage Still Recommended

- Visual review of premium layout at desktop, tablet, and narrow mobile widths.
- Human confirmation of destructive-action wording for restore, rollback, node disable, and future topology apply.
- Multi-browser confidence pass if UAT requires Firefox/WebKit.
- End-to-end confirmation of advanced production-only workflows once those features move beyond foundation/guarded status.
- Real backend login for all five roles once a safe test-user provisioning workflow exists; current role matrix is mock-mode UI coverage plus Platform Admin API coverage.

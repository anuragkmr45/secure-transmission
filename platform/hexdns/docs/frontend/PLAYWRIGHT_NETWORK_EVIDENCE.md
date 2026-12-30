# Playwright Network Evidence

Date: 2026-06-12  
Suite: strict browser API contract and mutation contract.

2026-07-08 update: the strict network evidence was rerun through `make lab-e2e-full-contract` and passed 31 tests. The broader `make e2e-all` suite passed 75 tests, and `make rc-validate` passed with repository, bundle, and support secret scans.

## Evidence Method

The strict Playwright suite installs `NetworkTracker` before navigation or action. The tracker records every browser request whose URL contains `/api/v1/`, including:

- HTTP method
- URL path
- status code
- failed request state
- whether `Idempotency-Key` was present for mutations

Authorization headers are never logged.

The key files are:

- `hexdns-console/e2e/fixtures/endpointMatrix.ts`
- `hexdns-console/e2e/utils/networkTracker.ts`
- `hexdns-console/e2e/specs/api-mode-hard-fail.spec.ts`
- `hexdns-console/e2e/specs/page-api-contract.spec.ts`
- `hexdns-console/e2e/specs/mutation-api-contract.spec.ts`
- `hexdns-console/e2e/specs/mock-mode-contract.spec.ts`

## Page Network Matrix

| Page | Expected API Calls | Observed By | Result |
|---|---|---|---:|
| Login | `POST /api/v1/auth/login`, `GET /api/v1/auth/me` | `api-mode-hard-fail.spec.ts` | PASS |
| Overview | `/ops/status`, `/ops/metrics-summary`, `/ops/alerts/active`, `/change-requests`, `/backups`, `/nodes` | `page-api-contract.spec.ts` | PASS |
| DNS Operations | `/zones`, `/records/search` | `page-api-contract.spec.ts` | PASS |
| Zones | `/zones` | `page-api-contract.spec.ts` | PASS |
| Records Search | `/records/search`, `/zones` | `page-api-contract.spec.ts` | PASS |
| Workflow | `/change-requests`, `/zones` | `page-api-contract.spec.ts` | PASS |
| Requests | `/change-requests` | `page-api-contract.spec.ts` | PASS |
| Fleet | `/nodes` | `page-api-contract.spec.ts` | PASS |
| Nodes | `/nodes` | `page-api-contract.spec.ts` | PASS |
| Topology | `/nodes`, `/zones`, `/topology`, `/topology/health`, `/topology/replication-status`, `/topology/tsig-keys/custody-status` | `page-api-contract.spec.ts` | PASS |
| Security/Compliance | `/security/compliance/summary`, `/audit/integrity/status` | `page-api-contract.spec.ts` | PASS |
| Audit | `/audit/export` | `page-api-contract.spec.ts` | PASS |
| Backup/DR | `/backups`, `/support-bundles` | `page-api-contract.spec.ts` | PASS |
| Backups | `/backups` | `page-api-contract.spec.ts` | PASS |
| Ops | `/ops/status`, `/ops/metrics-summary`, `/ops/alerts/active` | `page-api-contract.spec.ts` | PASS |
| DNSSEC | `/zones`, optional `/zones/{id}/dnssec` | `page-api-contract.spec.ts` | PASS |
| Secure DNS | `/secure-dns/status` | `page-api-contract.spec.ts` | PASS |
| Release/UAT | No live claim; static/foundation | `page-api-contract.spec.ts` | PASS |
| Settings | No live claim; static/foundation | `page-api-contract.spec.ts` | PASS |

## Mutation Network Matrix

| Action | Expected Request | Idempotency Required | Observed | Result |
|---|---|---:|---:|---:|
| Create zone | `POST /api/v1/zones` | Yes | Yes | PASS |
| Create change request | `POST /api/v1/change-requests` | Yes | Yes | PASS |
| Create backup | `POST /api/v1/backups` | Yes | Yes | PASS |
| Create support bundle | `POST /api/v1/support-bundles` | Yes | Yes | PASS |
| Create restore plan | `POST /api/v1/restores/plan` | Yes | Yes | PASS |
| Audit export | `POST /api/v1/audit/export` | Yes | Yes | PASS |
| Audit anchor | `POST /api/v1/audit/anchor` | Yes | Yes | PASS |
| Compliance report | `POST /api/v1/security/compliance/report` | Yes | Yes | PASS |
| Acceptance run | `POST /api/v1/ops/acceptance/run` | Yes | Yes | PASS |
| Topology validate | `POST /api/v1/topology/validate` | Yes | Yes | PASS |
| Replication check | `POST /api/v1/topology/replication/check` | Yes | Yes | PASS |
| TSIG rotation plan | `POST /api/v1/topology/tsig-keys/{id}/rotation-plan` | Yes | Yes | PASS |
| DNSSEC plan | `POST /api/v1/zones/{id}/dnssec/plan` | Yes | Yes | PASS |
| DNSSEC validate | `POST /api/v1/zones/{id}/dnssec/validate` | Yes | Yes | PASS |
| Secure DNS listener plan | `POST /api/v1/secure-dns/listeners` | Yes | Yes | PASS |

## Mock-Mode Network Evidence

`mock-mode-contract.spec.ts` listens for `/api/v1/` requests during mock login and overview navigation. It passed with zero Manager API calls.

## Missing Or Allowed Static Areas

| Area | Reason |
|---|---|
| Release/UAT page | Readiness/runbook content is intentionally static; live acceptance action is under `/ops`. |
| Settings pages | Foundation/admin shell only; no settings persistence endpoint is claimed. |
| Integrations details | Enterprise identity/OIDC/LDAP/MFA are foundation/disabled by default. |
| Deep topology editors | Topology status and safe checks are API-backed; production editing remains limited. |

## Final Test Result

- `make e2e-full-contract`: PASS, 31 tests.
- `make lab-e2e-full-contract`: PASS, clean lab start and cleanup.
- Final Docker state: clean.

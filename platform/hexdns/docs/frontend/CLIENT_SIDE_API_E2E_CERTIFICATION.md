# Client-Side API E2E Certification

Date: 2026-06-12  
Version: 0.22.0-rc2  
Scope: hard browser-side API certification for the latest Lovable Admin Console refresh.

## Executive Verdict

API-mode browser certification: PASS.

The Admin Console now proves real Manager API usage from the browser. Playwright network assertions observed the expected `/api/v1/...` requests for every API-backed main page and the exposed high-priority mutations. Mock mode remains separate and does not call `/api/v1`. The strict lab-wrapped suite passed and final Docker state was clean.

Human UAT can start for API-mode lab usage. This is still not a production GA certification.

2026-07-08 goal-mode rerun: `make lab-e2e-full-contract` passed 31 tests, `make e2e-all` passed 75 tests, `make rc-validate` passed, and final Docker cleanup left no running containers. The DNS operations journey now verifies the created Manager zone rather than relying on PowerDNS seed data.

## What Changed During Certification

- Hardened API/mock boundary so API mode no longer silently substitutes mock arrays or objects while loading or after API errors.
- Added source/test indicators: `source-badge`, `api-mode-indicator`, `mock-mode-indicator`, app hydration marker, login/action test IDs, and forbidden panel test ID.
- Added strict endpoint matrix and Playwright network tracker.
- Added strict E2E specs for API mode, page endpoint contracts, mutations/idempotency, role UI matrix, mock mode, route crawling, and rendered secret scan.
- Fixed browser integration issues found by tests:
  - Lab CORS now allows E2E frontend origins and `X-Request-ID`.
  - API login now verifies `/api/v1/auth/me` after storing the session token.
  - DNSSEC route no longer renders the nested backend `status` object directly.
  - Topology, overview, backup/DR, support bundle, and metrics views now make the expected API calls in API mode.

## Command Results

| Command | Result | Evidence |
|---|---:|---|
| `make frontend-build` | PASS | Vite client and SSR builds completed. |
| `make frontend-lint` | PASS | 0 errors, 21 warnings in the 2026-07-08 rerun. |
| `make e2e-api-contract` | PASS | 19 API-mode browser tests passed. |
| `make e2e-mutation-contract` | PASS | 3 mutation/idempotency tests passed. |
| `make e2e-role-matrix` | PASS | 6 mock role UI/gating tests passed. |
| `make e2e-mock-contract` | PASS | Mock mode rendered without `/api/v1` calls. |
| `make e2e-route-crawler` | PASS | All certified routes crawled without crashes. |
| `make e2e-no-secrets` | PASS | Rendered API-mode pages exposed no raw secret patterns. |
| `make e2e-full-contract` | PASS | 31 total strict browser contract tests passed. |
| `make lab-e2e-full-contract` | PASS | Clean lab start, 31 tests passed, lab cleaned. |
| `make fullstack-smoke` | PASS | Manager endpoints and API-mode frontend build passed. |
| `make frontend-api-smoke` | PASS | Manager health and API-mode build passed; token-specific checks skipped by that script. |
| `make rc-demo-smoke` | PASS | DNS, workflow, rollback, ops, support, fullstack demo path passed. |
| `make rc-validate` | PASS | Full release validation completed. |
| `make secret-scan` | PASS | No high-confidence secrets found. |
| `make bundle-secret-scan` | PASS | No high-confidence bundle secrets found. |
| `git diff --check` | PASS | No whitespace errors. |
| `make lab-down` + compose down | PASS | No lab containers remained. |

## API Mode Proof

`api-mode-hard-fail.spec.ts` proves:

- Login page renders in API mode.
- Browser sends `POST /api/v1/auth/login`.
- Browser sends `GET /api/v1/auth/me` after login.
- User lands on `/overview`.
- Core API-mode pages do not render mock-only source state.

`page-api-contract.spec.ts` proves every API-backed page sends its expected Manager API requests. `mutation-api-contract.spec.ts` proves exposed high-priority actions send the expected mutation request and include `Idempotency-Key` where required.

## Mock Mode Proof

`mock-mode-contract.spec.ts` proves:

- Mock login works without Manager API.
- Demo role selector works.
- Overview renders using mock source labels.
- No `/api/v1/` browser requests occur in mock mode.

## Endpoint Coverage Summary

| Page | Required browser API calls | Result |
|---|---|---:|
| Login | `POST /api/v1/auth/login`, `GET /api/v1/auth/me` | PASS |
| Overview | ops status, metrics summary, active alerts, change requests, backups, nodes | PASS |
| DNS Operations | zones, records search | PASS |
| Zones | zones | PASS |
| Records Search | records search, zones | PASS |
| Workflow | change requests, zones | PASS |
| Requests | change requests | PASS |
| Fleet | nodes | PASS |
| Nodes | nodes | PASS |
| Topology | nodes, zones, topology, topology health, replication status, TSIG custody | PASS |
| Security/Compliance | compliance summary, audit integrity | PASS |
| Audit | audit export | PASS |
| Backup/DR | backups, support bundles | PASS |
| Backups | backups | PASS |
| Ops | ops status, metrics summary, active alerts | PASS |
| DNSSEC | zones, optional zone DNSSEC status | PASS |
| Secure DNS | secure DNS status | PASS |
| Release/UAT | static/foundation page, no live claim | PASS |
| Settings | static/foundation page, no live claim | PASS |

## Mutation Coverage Summary

| Mutation | Browser request observed | Idempotency | Result |
|---|---|---:|---:|
| Create zone | `POST /api/v1/zones` | Yes | PASS |
| Create change request | `POST /api/v1/change-requests` | Yes | PASS |
| Create backup | `POST /api/v1/backups` | Yes | PASS |
| Create support bundle | `POST /api/v1/support-bundles` | Yes | PASS |
| Create restore plan | `POST /api/v1/restores/plan` | Yes | PASS |
| Audit export | `POST /api/v1/audit/export` | Yes | PASS |
| Audit anchor | `POST /api/v1/audit/anchor` | Yes | PASS |
| Compliance report | `POST /api/v1/security/compliance/report` | Yes | PASS |
| Acceptance run | `POST /api/v1/ops/acceptance/run` | Yes | PASS |
| Topology validate | `POST /api/v1/topology/validate` | Yes | PASS |
| Replication check | `POST /api/v1/topology/replication/check` | Yes | PASS |
| TSIG rotation plan | `POST /api/v1/topology/tsig-keys/{id}/rotation-plan` | Yes | PASS |
| DNSSEC plan | `POST /api/v1/zones/{id}/dnssec/plan` | Yes | PASS |
| DNSSEC validate | `POST /api/v1/zones/{id}/dnssec/validate` | Yes | PASS |
| Secure DNS listener plan | `POST /api/v1/secure-dns/listeners` | Yes | PASS |

## Role Coverage

Real API role-user provisioning is not exposed by the current Manager API. The hard API tests therefore use Platform Admin credentials for API traffic, while role visibility/action gating is verified in mock mode for all five UI roles.

| Role | Coverage | Result |
|---|---|---:|
| Platform Admin | Full sidebar/routes; API contracts use this actor. | PASS |
| DNS Admin | Operational sections visible; admin/security/settings restricted. | PASS |
| DNS Operator | Operational read/limited controls; high-risk buttons hidden. | PASS |
| Auditor | Read-only audit/compliance/ops/backups; mutations hidden. | PASS |
| App Owner | Request-oriented surfaces only; topology/security/backup/node/settings forbidden. | PASS |

Backend RBAC remains authoritative for all requests.

## No-Secret Proof

The rendered browser no-secret scan visited important API-mode pages and rejected raw patterns for private keys, bearer tokens, DB passwords, API keys, enrollment tokens, node credentials, and TSIG secrets. `make secret-scan` and `make bundle-secret-scan` also passed.

Allowed displays remain limited to masked/redacted placeholders, metadata names, and foundation labels.

## Final Docker State

`make lab-down`, `docker compose -f deploy/lab/docker-compose.yml --profile manager --profile ha down`, and `docker ps --format '{{.Names}}'` completed. Final `docker ps` output was empty.

## Remaining Limitations

- Real multi-role API login is not proven because there is no production user-management setup helper exposed for E2E. UI role gating is verified in mock mode; backend RBAC remains final.
- Release/UAT and settings pages are static/foundation surfaces unless explicitly linked to ops acceptance.
- Deep editors for production topology, full security policy management, identity provider lifecycle, DNSSEC enablement, and secure DNS activation remain intentionally partial/foundation.
- Chromium is the certified browser for this local E2E layer. Firefox/WebKit are future coverage.
- Existing frontend warnings remain non-blocking: Fast Refresh export warnings, selected hook dependency warnings, large Vite chunk warnings, and TanStack code-splitting warnings.

## UAT Recommendation

Human UAT can start for API-mode lab validation and mock-mode demos. Production GA remains a no-go until foundation areas are promoted, multi-role API fixtures are available, and production operator acceptance criteria are completed.

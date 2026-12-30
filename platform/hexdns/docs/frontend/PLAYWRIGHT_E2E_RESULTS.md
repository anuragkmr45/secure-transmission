# Playwright E2E Results

Date: 2026-06-12  
Playwright: 1.60.0  
Browser: Chromium  
Scope: pre-human-UAT browser certification for HexDNS Admin Console API mode, mock mode, roles, critical journeys, and no-secret rendering.

> 2026-06-16 stabilization update: `make e2e-all` is now lab-controlled and passes 75 tests. `make lab-e2e-smoke` and `make lab-e2e-full-contract` also pass. See `E2E_STABILIZATION_REPORT.md`.

> 2026-07-08 goal-mode update: the full Docker-backed frontend evidence was rerun for the HexDNS target review. `make e2e-all` passed 75 tests after the DNS operations test was corrected to assert the zone it creates. `make lab-e2e-smoke`, `make lab-e2e-full-contract`, `make fullstack-smoke`, `make rc-demo-smoke`, and `make rc-validate` passed. Frontend lint currently reports 21 warnings and 0 errors.

> 2026-08-01 console QA sweep update: full API-mode and mock-mode browser evidence was rerun against the HexDNS lab Manager and a live enrolled Agent on `work/coding-dev`. `npm run e2e:api` passed 171 tests with 1 expected mock-only skip; `npm run e2e:mock` passed 25 tests with 1 expected API-only skip. A bounded live exploratory sweep visited 28 routes including dynamic zone, node, and request detail pages, clicked visible tabs, and reported no browser console, request, or API errors after excluding the intentional unknown-route 404. `npm run build`, `npm run lint`, `npm run test:bff`, `npm run test:ssr-security`, and Dockerized `go test ./cmd/hexdns-manager ./internal/api -count=1` passed. Lint still reports 16 existing Fast Refresh warnings and 0 errors. Frozen Bun install remained blocked by stale private package mirror URLs in `bun.lock`; local npm install from the public registry was used for this validation pass.

## Executive Result

Playwright E2E infrastructure is installed and both the journey suite and hard browser contract suite pass:

- `make e2e-smoke`: PASS
- `make e2e-api`: PASS, 36 tests
- `make e2e-mock`: PASS, 9 tests
- `make e2e-roles`: PASS, 7 tests
- `make e2e-critical`: PASS, 10 tests
- `make e2e-all`: PASS, 75 tests
- `make lab-e2e-smoke`: PASS
- `make e2e-api-contract`: PASS, 19 tests
- `make e2e-mutation-contract`: PASS, 3 tests
- `make e2e-role-matrix`: PASS, 6 tests
- `make e2e-mock-contract`: PASS, 1 test
- `make e2e-route-crawler`: PASS, 1 test
- `make e2e-no-secrets`: PASS, 1 test
- `make e2e-full-contract`: PASS, 31 tests
- `make lab-e2e-full-contract`: PASS

The broader release regression also passed after one backend audit-chain race fix:

- `make frontend-build`: PASS
- `make frontend-lint`: PASS with 22 existing warnings and 0 errors
- `make fullstack-smoke`: PASS
- `make rc-demo-smoke`: PASS
- `make rc-validate`: PASS

## Commands Run

| Command | Result | Notes |
|---|---|---|
| `git status --short` | PASS | Dirty tree contains E2E infra/docs plus narrow fixes. |
| `docker info` | PASS | Docker daemon available. |
| `make frontend-build` | PASS | Vite client and SSR builds completed; existing chunk-size warnings remain. |
| `make frontend-lint` | PASS | 0 errors, 22 existing warnings. |
| `make fullstack-smoke` | PASS | Lab Manager API and frontend API-mode build/data smoke passed. |
| `make rc-demo-smoke` | PASS | DNS, workflow, rollback, observability, support bundle, and fullstack demo path passed. |
| `make e2e-install` | PASS | Installed Chromium browser. |
| `make e2e-mock` | PASS | 9 mock-mode tests passed. |
| `make e2e-api` | PASS | 36 API-mode tests passed. |
| `make e2e-roles` | PASS | 7 role tests passed. |
| `make e2e-critical` | PASS | 10 critical journey tests passed. |
| `make e2e-all` | PASS | 75 total tests passed in the current lab-controlled suite. |
| `make lab-e2e-smoke` | PASS | Started clean lab, ran API critical, role, and mock tests, then cleaned lab. |
| `make e2e-api-contract` | PASS | Browser network proof for 19 API-mode page/login tests. |
| `make e2e-mutation-contract` | PASS | Browser network and idempotency proof for 3 grouped mutation tests. |
| `make e2e-role-matrix` | PASS | 6 role matrix tests passed in mock mode. |
| `make e2e-mock-contract` | PASS | Mock mode emitted no `/api/v1` calls. |
| `make e2e-route-crawler` | PASS | All certified routes crawled without crashes. |
| `make e2e-no-secrets` | PASS | Rendered API-mode no-secret scan passed. |
| `make e2e-full-contract` | PASS | 31 aggregate strict contract tests passed. |
| `make lab-e2e-full-contract` | PASS | Clean lab start, strict suite, cleanup. |
| `make e2e-all` | PASS after stabilization | Now starts/bootstraps/cleans lab and runs all 75 Playwright tests. |
| `make e2e-smoke` | FAIL then PASS | Initially failed because the smoke target required Manager API. Fixed target to mock smoke; rerun passed. |
| `make audit-integrity-smoke` | PASS after fix | Used to prove PostgreSQL audit-chain serialization fix before rerunning RC validation. |
| `make rc-validate` | FAIL then PASS | First run failed at audit integrity due concurrent audit hash-chain fork. Fixed PostgreSQL audit append serialization; rerun passed full RC validation. |
| `make secret-scan` | PASS via `rc-validate` | No high-confidence secrets. |
| `make bundle-secret-scan` | PASS via `rc-validate` | No high-confidence secrets in offline bundle. |
| `make e2e-all` | PASS on 2026-07-08 | 75 tests passed after the DNS operations journey asserted the created zone instead of assuming seeded Manager data. |

## Fixes Made During Certification

### Playwright smoke target

`e2e-smoke` was intended to be a minimal browser smoke but initially ran API login, requiring Manager API. It now runs the mock-mode smoke:

```sh
playwright test --project=mock e2e/specs/11-mock-mode.spec.ts
```

API-mode coverage remains under `e2e-api`, `e2e-critical`, and `lab-e2e-smoke`.

### CORS request ID header

Browser API login sends `X-Request-ID`. Manager CORS allowed headers now include `X-Request-ID`, fixing API-mode browser preflight while keeping CORS config-gated.

### Mock role persistence

Mock-mode login now synchronizes the selected demo role into the frontend role context before navigation, and the role provider listens for the local role-change event. This keeps the latest Lovable mock role selector deterministic for Playwright and UAT demos.

### PostgreSQL audit chain serialization

`rc-validate` exposed an audit hash-chain race after many concurrent lab/API operations. PostgreSQL audit appends now run in a transaction and take a transaction-scoped advisory lock before reading the previous hash. This prevents concurrent audit events from creating a forked chain.

## E2E Coverage Summary

| Area | Result |
|---|---|
| API mode login/session/logout | PASS |
| Mock mode login/role selector | PASS |
| Route smoke across major pages | PASS |
| Role sidebar visibility | PASS |
| Restricted route forbidden state | PASS |
| High-risk action hiding for auditor | PASS |
| DNS zone form/search and record search | PASS |
| Workflow create and guarded execute/rollback | PASS |
| Fleet/node health surfaces | PASS |
| Topology/replication/TSIG redaction surfaces | PASS |
| Security/compliance/audit surfaces | PASS |
| Backup/DR/support surfaces | PASS |
| Observability/release UAT surfaces | PASS |
| DNSSEC/secure DNS/integrations foundation pages | PASS |
| Rendered UI no-secret scan | PASS |
| Strict page API network matrix | PASS |
| Strict mutation/idempotency matrix | PASS |
| Strict mock-mode no-API-call proof | PASS |

## Artifacts

Playwright produced ignored local artifacts during failed runs and final passes:

- `hexdns-console/test-results/`
- `hexdns-console/playwright-report/`

These directories are ignored and should not be committed.

## Known Warnings

- `npm` reports the existing `always-auth` config warning.
- TanStack Router reports route-file exports that are not code split.
- Frontend lint still reports 22 existing warnings, mostly Fast Refresh export warnings and hook dependency warnings.
- Vite reports existing large chunk warnings.

None of these warnings failed the build, lint, E2E, fullstack, RC demo, or RC validation runs.

## UAT Recommendation

Human UAT can start for the current internal RC after final lab cleanup. The browser suite now gives automated pre-UAT confidence for real API mode, mock mode, role visibility, critical journeys, and rendered secret safety.

Production GA is still not implied by these tests. Advanced foundation areas remain intentionally guarded or partial as documented in release limitations.

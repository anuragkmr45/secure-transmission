# API Integration Restored Report

> Superseded runtime update: The Docker/Manager blocker described below was resolved during final certification on 2026-06-12. See `docs/frontend/FINAL_FRONTEND_RUNTIME_CERTIFICATION.md`, `docs/frontend/CLIENT_SIDE_API_E2E_CERTIFICATION.md`, and `docs/frontend/PLAYWRIGHT_NETWORK_EVIDENCE.md` for the current verdict: strict browser network contracts, `make lab-e2e-full-contract`, `make fullstack-smoke`, `make rc-demo-smoke`, `make rc-validate`, backend tests/lint, secret scans, and final lab cleanup all passed.

Date: 2026-06-11

## Summary

The latest Lovable UI now has the Manager API integration foundation restored while preserving the premium visual design and routes. Mock mode remains available, API mode is configurable, auth calls the Manager API, protected app routes consult auth state, and core operational pages now use API-backed query hooks with mock fallback.

Full end-to-end API smoke could not be completed in this environment because Docker is installed but its daemon socket is unavailable.

## Files Restored / Adapted

Restored from the `v0.22.0-rc1` API contract and adapted to the current UI:

- `hexdns-console/.env.example`
- `hexdns-console/src/lib/api/client.ts`
- `hexdns-console/src/lib/api/config.ts`
- `hexdns-console/src/lib/api/auth.tsx`
- `hexdns-console/src/lib/api/queries.ts`

Integrated with the current Lovable shell:

- `hexdns-console/src/routes/__root.tsx`
- `hexdns-console/src/routes/login.tsx`
- `hexdns-console/src/components/app/AppShell.tsx`
- `hexdns-console/src/components/app/TopBar.tsx`
- `hexdns-console/src/components/app/SourceBadge.tsx`
- `hexdns-console/src/lib/role.tsx`

API-backed page rewires:

- `hexdns-console/src/routes/_app.overview.tsx`
- `hexdns-console/src/routes/_app.zones.tsx`
- `hexdns-console/src/routes/_app.zones.$id.tsx`
- `hexdns-console/src/routes/_app.records.search.tsx`
- `hexdns-console/src/routes/_app.requests.tsx`
- `hexdns-console/src/routes/_app.requests.$id.tsx`
- `hexdns-console/src/routes/_app.workflows.tsx`
- `hexdns-console/src/routes/_app.nodes.tsx`
- `hexdns-console/src/routes/_app.nodes.$id.tsx`
- `hexdns-console/src/routes/_app.fleet.tsx`
- `hexdns-console/src/routes/_app.dns-ops.tsx`
- `hexdns-console/src/routes/_app.topology.tsx`
- `hexdns-console/src/routes/_app.backups.tsx`
- `hexdns-console/src/routes/_app.backup-dr.tsx`
- `hexdns-console/src/routes/_app.audit.tsx`
- `hexdns-console/src/routes/_app.ops.tsx`
- `hexdns-console/src/routes/_app.security-compliance.tsx`
- `hexdns-console/src/routes/_app.dnssec.tsx`
- `hexdns-console/src/routes/_app.secure-dns.tsx`

## API Configuration

Restored environment controls:

```env
VITE_HEXDNS_API_MODE=mock
VITE_HEXDNS_API_BASE_URL=http://127.0.0.1:18080
VITE_HEXDNS_USE_MOCKS=true
VITE_HEXDNS_API_TIMEOUT_MS=15000
VITE_HEXDNS_APP_VERSION=0.22.0-rc1
VITE_HEXDNS_ENVIRONMENT=airgap-lab
```

Default remains mock mode. API mode is enabled with `VITE_HEXDNS_API_MODE=api` or `VITE_HEXDNS_USE_MOCKS=false`.

## Client Behavior

Restored API client supports:

- Manager base URL configuration
- JSON response envelope parsing
- bearer token storage in local storage
- `Authorization: Bearer <token>` for authenticated requests
- request timeout
- `X-Request-ID`
- `Idempotency-Key` for mutations
- structured `ApiError`
- explicit messages for `401`, `403`, `409`, and `422`

No tokens or credentials are logged by the client.

## Auth Status

Implemented:

- API mode login calls `POST /api/v1/auth/login`
- API mode session refresh calls `GET /api/v1/auth/me`
- API mode logout calls `POST /api/v1/auth/logout`
- app shell redirects unauthenticated API-mode users to `/login`
- mock mode keeps the Lovable demo role selector
- top bar displays authenticated actor metadata where available

Remaining partials:

- The browser smoke that proves live login could not run because the lab Manager was not running and Docker daemon was unavailable.
- Backend permission names are still collapsed to the existing UI role model for route visibility; action-level permission gating should be refined in the next pass.

## Endpoints Connected

Read/query hooks now cover:

- `/api/v1/ops/status`
- `/api/v1/ops/metrics-summary`
- `/api/v1/ops/alerts/active`
- `/api/v1/zones`
- `/api/v1/zones/{id}/records`
- `/api/v1/records/search`
- `/api/v1/nodes`
- `/api/v1/change-requests`
- `/api/v1/backups`
- `/api/v1/support-bundles`
- `/api/v1/topology`
- `/api/v1/topology/health`
- `/api/v1/topology/replication-status`
- `/api/v1/topology/tsig-keys/custody-status`
- `/api/v1/security/compliance/summary`
- `/api/v1/audit/integrity/status`
- `/api/v1/audit/export`
- `/api/v1/zones/{id}/dnssec`
- `/api/v1/secure-dns/status`
- `/api/v1/version`

Mutation paths wired where the current UI already exposes actions:

- `POST /api/v1/change-requests/{id}/approve`
- `POST /api/v1/change-requests/{id}/reject`
- `POST /api/v1/change-requests/{id}/execute`
- `POST /api/v1/change-requests/{id}/schedule`
- `POST /api/v1/change-requests/{id}/rollback`
- `POST /api/v1/backups`
- `POST /api/v1/backups/{id}/verify`
- `POST /api/v1/restores/plan`
- `POST /api/v1/support-bundles`
- `POST /api/v1/zones/{id}/records`
- `PATCH /api/v1/records/{id}`
- `DELETE /api/v1/records/{id}`

All API-mode mutations above use `Idempotency-Key`.

## Page Status

| Page | Status |
|---|---|
| Login | API-backed in API mode; mock role selector only in mock mode |
| Overview | API-backed for ops status, alerts, nodes, requests, backups |
| DNS zones | API-backed list and detail records |
| Record search | API-backed search with zone lookup |
| DNS operations | API-backed zones/records with existing premium state controls |
| Workflows / requests | API-backed list/detail and core approval/execute/rollback mutations |
| Nodes / fleet | API-backed list/detail/fleet inventory |
| Topology | API-backed nodes/zones/topology health, TSIG remains partially fixture-backed |
| Backups / Backup DR | API-backed backup list and create/verify/support/restore-plan actions |
| Audit | API-backed audit export mapping |
| Ops | API-backed ops status and alerts; acceptance table remains static |
| Security/compliance | API-backed compliance summary and audit integrity signals; many security drills remain static |
| DNSSEC | API-backed DNSSEC status signal |
| Secure DNS | API-backed secure DNS status signal |
| Release/UAT | Still largely static/demo |
| Integrations/settings/resolver | Still largely static/foundation with existing mock data |

## Role UI Status

Implemented:

- Platform Admin, DNS Admin, DNS Operator, Auditor, and App Owner visibility remains intact.
- In API mode, `RoleProvider` derives the effective role from `/auth/me` actor roles.
- In mock mode, the local demo role selector still controls the UI.
- Restricted pages still render the premium `ForbiddenPanel`.

Partial:

- UI role mapping currently normalizes backend roles into the existing five-role model.
- Fine-grained backend permissions should drive individual button/action visibility in a follow-up.

## Error Handling

Implemented:

- `ApiError` maps `401`, `403`, `409`, `422`, timeout, and network errors.
- Login, workflow mutations, backup actions, and record mutations show structured toast errors.
- API-mode unauthenticated app routes redirect to `/login`.

Remaining:

- Page-level conflict/validation panels should be added for record/workflow forms beyond toast-level errors.

## Verification Results

| Command | Result | Notes |
|---|---|---|
| `make frontend-build` | PASS | Vite build succeeded. Existing chunk-size warning remains non-fatal. |
| `make frontend-lint` | PASS | 0 errors, 23 warnings. Warnings are Fast Refresh/export warnings and hook dependency warnings. |
| `git diff --check` | PASS | No whitespace errors. |
| Frontend secret-pattern scan | PASS | No raw private key, bearer token, TSIG secret, node credential, enrollment token, or DB password matches found. |
| `make fullstack-smoke` | BLOCKED | Docker daemon unavailable: cannot connect to `/Users/anuragkumar/.docker/run/docker.sock`. |
| `make frontend-api-smoke` | BLOCKED | Manager was not running at `127.0.0.1:18080`; lab start is Docker-blocked. |
| `make rc-demo-smoke` | BLOCKED | Docker daemon unavailable during `make lab-down`. |
| `make test` | BLOCKED | Make target uses Docker `golang:1.22-alpine`; Docker daemon unavailable. |
| `make lint` | BLOCKED | Make target uses Docker `golang:1.22-alpine`; Docker daemon unavailable. |
| Local `go test` / `go vet` fallback | BLOCKED | `go` binary is not installed locally. |

## UAT Readiness Verdict

Frontend is ready for mock-mode visual UAT and is structurally ready for API-mode UAT once Docker/lab is available to run the fullstack checks. The API integration layer and core read/mutation paths are restored, but live API login and endpoint behavior could not be proven in this environment because the Manager API could not be started.

Not production-GA ready from frontend verification alone:

- fullstack API smoke is not verified
- several advanced pages remain partial/static
- action-level permission gating should be made permission-specific
- route-level query error/empty/403/409/422 states need more page-specific polish

Recommended next step: start Docker Desktop or a compatible Docker daemon, then run `make frontend-api-smoke`, `make fullstack-smoke`, and `make rc-demo-smoke` against the lab Manager.

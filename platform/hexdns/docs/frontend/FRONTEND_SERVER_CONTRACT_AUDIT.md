# Frontend-Server Contract Audit

> Superseded status note: This 2026-06-11 audit intentionally describes the API-regressed Lovable replacement before restore work. The current 2026-06-12 verdict is in `FINAL_FRONTEND_RUNTIME_CERTIFICATION.md`, `CLIENT_SIDE_API_E2E_CERTIFICATION.md`, and `PLAYWRIGHT_NETWORK_EVIDENCE.md`.

Date: 2026-06-11  
Repository: `/Users/anuragkumar/Desktop/airgap_dns`  
Baseline tag: `v0.22.0-rc1`  
Scope: Latest Lovable UI replacement versus Manager API contract

## Executive Summary

The latest Lovable UI replacement is buildable and lintable, but it is not aligned with the server for real API-integrated operation. The replacement removed the previous API client/auth/query layer and `.env.example`, and current page routes primarily read fixture data from `hexdns-console/src/lib/mock/data.ts`.

Mock/demo mode is viable for visual UAT review. Real API mode is not currently functional. The frontend and server should be considered contract-misaligned until the API layer from `v0.22.0-rc1` is restored/adapted and pages are rewired to backend endpoints with loading/error/conflict/RBAC states.

## Repo Hygiene Result

| Check | Result |
| --- | --- |
| `pwd` | `/Users/anuragkumar/Desktop/airgap_dns` |
| Branch | `main` |
| Tags | `v0.22.0-rc1` |
| Root remote | none reported by `git remote -v` |
| Nested frontend `.git` | none found under `hexdns-console` |
| Frontend `.gitignore` | `hexdns-console/.gitignore` exists |
| Frontend dirty state | many modified/deleted/untracked Lovable replacement files |
| Hygiene cleanup | none performed |

## Verification Commands

| Command | Result | Notes |
| --- | --- | --- |
| `make frontend-build` | PASS | Build succeeded. Non-fatal chunk-size and third-party SSR warnings remain. |
| `make frontend-lint` | PASS | 0 errors, 15 Fast Refresh warnings. |
| `git diff --check` | PASS | No whitespace errors at audit time. |
| `docker version` | BLOCKED | Docker client exists, but daemon is unavailable at `/Users/anuragkumar/.docker/run/docker.sock`. |
| `make fullstack-smoke` | NOT RUN | Docker unavailable. |
| `make frontend-api-smoke` | NOT RUN | Docker unavailable. |
| `make rc-demo-smoke` | NOT RUN | Docker unavailable. |
| `make test` | NOT RUN | Docker unavailable; backend test target uses Docker. |
| `make lint` | NOT RUN | Docker unavailable; backend lint target uses Docker. |

Docker failure recorded:

```text
failed to connect to the docker API at unix:///Users/anuragkumar/.docker/run/docker.sock;
check if the path is correct and if the daemon is running
```

## Backend API Inventory Summary

The Manager API source of truth is `services/manager-api/openapi/openapi.yaml` plus release fixtures under `docs/release/api-fixtures/`. The contract version is `0.22.0-rc1`, envelope shape is `data/meta/errors`, and mutation endpoints generally require `Idempotency-Key`.

| Group | Key Endpoints | Auth/RBAC | Request / Idempotency | Expected UI State |
| --- | --- | --- | --- | --- |
| Auth/session/API tokens | `POST /api/v1/auth/login`, `POST /api/v1/auth/logout`, `GET /api/v1/auth/me`, `/api/v1/auth/api-tokens`, `/api/v1/auth/change-password` | Login public; token/session endpoints protected; API token admin requires `security:read/write` | Token create/rotate/revoke and password change require idempotency where mutating | Login form, session guard, token report, token create/rotate/revoke confirmation, 401 handling |
| Overview/ops/metrics/diagnostics | `/metrics`, `/api/v1/ops/status`, `/api/v1/ops/diagnostics`, `/api/v1/ops/metrics-summary`, `/api/v1/ops/alerts/active`, `/api/v1/ops/acceptance/*` | `ops:read`, `diagnostics:read`, `ops:write` for acceptance run | Acceptance run requires idempotency | Status dashboard, sanitized diagnostics, active alerts, acceptance run progress |
| DNS zones/records | `/api/v1/zones`, `/api/v1/zones/{id}`, `/api/v1/zones/{id}/records`, `/api/v1/records/{id}`, `/api/v1/records/search`, `/api/v1/dns/plan`, `/api/v1/dns/apply` | Protected; direct apply guarded by `dns:apply` and disabled by default | Zone/record mutations and direct apply require idempotency | CRUD forms, validation, conflict handling, CNAME conflict display, dangerous delete confirmation |
| Workflow/change requests | `/api/v1/change-requests`, `/submit`, `/approve`, `/reject`, `/schedule`, `/execute`, `/rollback`, `/diff`, `/rollback-plan` | `requests:*`, `approvals:approve`, `dns:apply` | Mutations require idempotency; execute/rollback disabled unless explicitly enabled | Draft editor, approval quorum, stale diff warning, schedule, execute, rollback guarded actions |
| Nodes/agents | `/api/v1/nodes`, `/enrollment-tokens`, `/desired-state`, `/health`, `/config-applies`, `/api/v1/agent/*` | Admin node APIs require `nodes:*`; agent APIs use node credential | Enrollment/disable/desired-state mutations require idempotency | Fleet view, enrollment token one-time display, health and apply detail views, desired state viewer |
| HA topology/replication/TSIG/failover | `/api/v1/topology/*`, `/api/v1/zones/{id}/replication-*`, `/api/v1/topology/tsig-keys*`, `/failover/*` | `topology:*`, `topology:tsig_*` | Mutating topology, replication checks, TSIG lifecycle, failover record require idempotency | Topology model, validation plan, TSIG redacted metadata, replication status, failover dry-run |
| Deployment/UAT/acceptance | `/api/v1/deployments/*` | `deployments:*` | Profile/plan/simulate/acceptance/cancel mutations require idempotency | Inventory validation, rollout waves, rollback plan, acceptance gates |
| Security/compliance/audit | `/api/v1/security/*`, `/api/v1/audit/integrity/*`, `/api/v1/audit/export`, `/api/v1/audit/anchor` | `security:*`, `audit:read` | Compliance report, audit verify/export/anchor, break-glass, session revoke require idempotency where mutating | Compliance dashboard, audit integrity, break-glass status, identity provider foundation, redacted exports |
| Backup/restore/support | `/api/v1/backups`, `/verify`, `/manifest`, `/download`, `/api/v1/restores/*`, `/api/v1/support-bundles/*` | `backups:*`, `support:*` | Backup create, verify, restore create/cancel, support create require idempotency | Backup status, encrypted metadata, restore plan blocked-by-default warning, support bundle sanitized status |
| DNSSEC | `/api/v1/zones/{id}/dnssec`, `/plan`, `/enable`, `/disable`, `/validate`, `/trust-anchor` | `dns:plan`, `dns:apply`, `dns:export` | Enable/disable/validate require idempotency | DNSSEC status, plan, guarded enable/disable, trust-anchor export |
| Secure DNS | `/api/v1/secure-dns/policies`, `/listeners`, `/listeners/{id}/validate`, `/status` | `dns:plan`, `dns:apply` | Policy/listener create and validate require idempotency | DoT/DoH/DoQ planning, listener forms, certificate expiry/status, unsupported-state display |
| Enterprise identity/audit anchoring/encrypted backup | Identity providers, group mapping validate, audit export/anchor, backup encryption metadata | `security:*`, `audit:read`, `backups:*` | Provider create/test, audit anchor/export, encrypted backup require idempotency where mutating | LDAP/OIDC disabled-by-default status, bind-test result, local audit anchor, encrypted backup warning |
| Release/RC/UAT | Release fixtures, acceptance and deployment APIs, docs | Mostly `ops:*`/`deployments:*` | Acceptance/deployment mutations require idempotency | UAT readiness, RC validation status, limitations, rollout checklists |
| Settings/notices | Settings UI has no dedicated OpenAPI group; notices are frontend docs/static | N/A | N/A | Static/local settings, OSS notices, future API mapping needed |

## Frontend Route Inventory Summary

Current route files under `hexdns-console/src/routes` cover the major product surfaces:

| Route | Current Data Source | API Mode Support | Mock Mode Support | Contract State |
| --- | --- | --- | --- | --- |
| `/login` | Local state + demo role context | Missing | Present | `MOCK_ONLY` |
| `/overview` | `@/lib/mock/data` | Missing | Present | `MOCK_ONLY` |
| `/dns-ops` | `zones`, `records` fixtures | Missing | Present | `MOCK_ONLY` despite source badge saying API |
| `/zones` | `zones` fixtures | Missing | Present | `MOCK_ONLY` |
| `/zones/$id` | `zones`, `records`, `auditEvents` fixtures and local validators | Missing | Present | `MOCK_ONLY` |
| `/records/search` | `records`, `zones` fixtures | Missing | Present | `MOCK_ONLY` |
| `/resolver` | Static/local panel + confirmation dialogs | Missing | Present | `STATIC_ONLY` |
| `/dnssec` | New route; no API client present | Missing | Present/static | `STATIC_ONLY` |
| `/secure-dns` | New route; no API client present | Missing | Present/static | `STATIC_ONLY` |
| `/workflows` | `changeRequests` fixtures | Missing | Present | `MOCK_ONLY` |
| `/requests` | `changeRequests` fixtures | Missing | Present | `MOCK_ONLY` |
| `/requests/$id` | `changeRequests` fixtures | Missing | Present | `MOCK_ONLY` |
| `/fleet` | `nodes` fixtures | Missing | Present | `MOCK_ONLY` |
| `/nodes` | `nodes` fixtures | Missing | Present | `MOCK_ONLY` |
| `/nodes/$id` | `nodes` fixtures | Missing | Present | `MOCK_ONLY` |
| `/topology` | `nodes`, `zones`, `tsigKeys` fixtures | Missing | Present | `MOCK_ONLY` |
| `/security-compliance` | In-route fixtures/static arrays | Missing | Present | `STATIC_ONLY` |
| `/security` | `users`, `apiTokens`, `tsigKeys` fixtures | Missing | Present | `MOCK_ONLY` |
| `/integrations` | Static identity foundation cards | Missing | Present | `STATIC_ONLY` |
| `/audit` | `auditEvents` fixtures | Missing | Present | `MOCK_ONLY` |
| `/backup-dr` | `backups` fixtures and static drill flows | Missing | Present | `MOCK_ONLY` |
| `/backups` | `backups` fixtures | Missing | Present | `MOCK_ONLY` |
| `/ops` | In-route/static metrics and alerts | Missing | Present | `STATIC_ONLY` |
| `/release-uat` | Static UAT/readiness content | Missing | Present | `STATIC_ONLY` |
| `/settings` | Static settings | Missing | Present | `STATIC_ONLY` |
| `/settings/notices` | `ossComponents` fixtures | Missing | Present | `MOCK_ONLY` |
| `/setup` | Static setup wizard | Missing | Present | `STATIC_ONLY` |

## Deleted API Files

The following API integration files existed at `v0.22.0-rc1` and are deleted in the current replacement:

- `hexdns-console/.env.example`
- `hexdns-console/src/lib/api/auth.tsx`
- `hexdns-console/src/lib/api/client.ts`
- `hexdns-console/src/lib/api/config.ts`
- `hexdns-console/src/lib/api/queries.ts`

Current `hexdns-console/src/lib/api` contains only `example.functions.ts`, which is a TanStack example server function and not the Manager API client.

## Comparison With `v0.22.0-rc1`

The tagged RC had:

- `apiConfig` with `VITE_HEXDNS_API_MODE=mock|api`, `VITE_HEXDNS_API_BASE_URL`, `VITE_HEXDNS_USE_MOCKS`, timeout, and app version.
- `apiRequest<T>()` wrapper with bearer token storage, `Idempotency-Key`, timeout handling, envelope parsing, request-id propagation, and structured 401/403/409/422 messages.
- `AuthProvider` that called `/api/v1/auth/login`, `/api/v1/auth/me`, and `/api/v1/auth/logout` in API mode while preserving mock mode.
- `useHexDNSQuery` and hooks for ops status, zones, records, nodes, change requests, backups, support bundles, topology, replication status, TSIG custody, compliance, audit, DNSSEC, and secure DNS.
- `.env.example` documenting API/mock mode.

The latest replacement removed that integration and replaced real API/session behavior with:

- `src/lib/role.tsx`: local demo role context stored in `localStorage`.
- `src/routes/login.tsx`: simulated local login that navigates to `/overview`.
- Route components that import fixture data directly.
- `SourceBadge` presentation metadata that labels some pages as `api` or `live`, but does not perform API requests.

## Real API Mode Verdict

Status: **NOT READY / REGRESSED**

Reasons:

- No runtime API mode config exists.
- No API base URL config exists.
- No bearer/session handling exists.
- No `/auth/login`, `/auth/me`, or `/auth/logout` integration exists.
- No query hooks or typed fetch wrapper exists.
- No mutation helper with idempotency keys exists.
- No structured 401/403/409/422 error mapping exists.
- No fullstack smoke could be run because Docker is unavailable.

## Mock Mode Verdict

Status: **READY FOR VISUAL/DEMO REVIEW WITH LIMITATIONS**

Reasons:

- Build passes.
- Lint passes with warnings only.
- Route tree covers the major product surfaces.
- Demo role visibility and forbidden panels exist.
- Fixtures are broad enough for a realistic visual demo.

Limitations:

- Mock state can diverge from backend response shapes.
- Dangerous actions are simulated and not backend-guarded.
- Source badges can overstate API readiness because no API client is active.

## Secret Safety Review

Static scan matches in the frontend are labels/placeholders/redacted UI copy such as `password`, `token`, `secret`, `credential`, `Bearer token`, and masked values. No obvious raw private keys, TSIG secrets, DB passwords, node credentials, enrollment tokens, or bearer tokens were found in frontend source during this audit.

## Overall Verdict

The frontend and server are **not currently aligned for API-integrated UAT**. The backend contract is broad and stable enough for integration, but the current frontend is fixture/static driven. The next implementation step should restore/adapt the RC API client layer and reconnect pages incrementally, using the gap register and restore plan in this audit set.

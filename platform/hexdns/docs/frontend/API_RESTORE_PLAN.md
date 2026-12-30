# API Restore Plan

> Superseded status note: This restore plan has been executed. Current runtime and browser network evidence lives in `API_INTEGRATION_RESTORED_REPORT.md`, `FINAL_FRONTEND_RUNTIME_CERTIFICATION.md`, `CLIENT_SIDE_API_E2E_CERTIFICATION.md`, and `PLAYWRIGHT_NETWORK_EVIDENCE.md`.

This plan restores real Manager API integration after the latest Lovable UI replacement without redesigning the UI. The current UI should be kept visually intact; the work is to reconnect data, auth, permissions, mutation safety, and error states.

## Files To Restore From `v0.22.0-rc1`

Restore these files as the baseline API layer:

| File | Source tag path | Purpose |
|---|---|---|
| `hexdns-console/src/lib/api/client.ts` | `v0.22.0-rc1:hexdns-console/src/lib/api/client.ts` | Typed fetch wrapper, BFF cookie credentials, browser-`Authorization` stripping, request id handling, idempotency key generation, timeout, envelope parsing, structured `ApiError`. |
| `hexdns-console/src/lib/api/config.ts` | `v0.22.0-rc1:hexdns-console/src/lib/api/config.ts` | `VITE_HEXDNS_API_MODE`, `VITE_HEXDNS_API_BASE_URL`, `VITE_HEXDNS_USE_MOCKS`, timeout, app version. |
| `hexdns-console/src/lib/api/auth.tsx` | `v0.22.0-rc1:hexdns-console/src/lib/api/auth.tsx` | Auth provider, login/logout/refresh, `/auth/me`, permission helpers, mock-mode actor fallback. |
| `hexdns-console/src/lib/api/queries.ts` | `v0.22.0-rc1:hexdns-console/src/lib/api/queries.ts` | Query hooks and mock/API adapters for ops, zones, records, nodes, workflows, topology, backup, support, audit, compliance, DNSSEC, secure DNS. |
| `hexdns-console/.env.example` | `v0.22.0-rc1:hexdns-console/.env.example` | Documented mock/API mode configuration and lab API base URL. |

Reference commands for the implementation slice:

```bash
git show v0.22.0-rc1:hexdns-console/src/lib/api/client.ts
git show v0.22.0-rc1:hexdns-console/src/lib/api/config.ts
git show v0.22.0-rc1:hexdns-console/src/lib/api/auth.tsx
git show v0.22.0-rc1:hexdns-console/src/lib/api/queries.ts
git show v0.22.0-rc1:hexdns-console/.env.example
```

Do not blindly overwrite the new Lovable UI routes. Restore the API layer, then adapt routes one page at a time.

## Target Architecture

### Modes

Keep two modes:

- Mock mode: default for static UI/demo use. Uses `src/lib/mock/data.ts` and local role fallback.
- API mode: uses Manager API through `src/lib/api/*`, real auth, real permissions, real query responses, and real mutation errors.

Required environment variables:

```env
VITE_HEXDNS_API_MODE=mock
VITE_HEXDNS_API_BASE_URL=http://127.0.0.1:18080
VITE_HEXDNS_USE_MOCKS=true
VITE_HEXDNS_API_TIMEOUT_MS=10000
VITE_HEXDNS_APP_VERSION=0.22.0-rc1
```

### Auth Flow

1. Login page keeps current visual layout.
2. In mock mode, login can use the demo actor/role path.
3. In API mode, login submits to `POST /api/v1/auth/login`.
4. The BFF stores Manager/Keycloak credentials server-side and returns only an opaque secure session cookie; browser JavaScript does not receive an access or refresh token.
5. Load actor and permissions from `GET /api/v1/auth/me` through the same-origin BFF.
6. Logout calls `POST /api/v1/auth/logout`, revoking server-side session state and clearing the cookie.
7. Protected routes derive access from backend permissions.

### Request / Error Handling

Use the restored client behavior:

- Send same-origin cookie credentials in API mode; strip any browser-supplied `Authorization` header before the request leaves the console.
- Add request id metadata where supported.
- Add `Idempotency-Key` for every mutation.
- Respect timeout configuration.
- Parse Manager response envelope.
- Map structured API errors:
  - `401`: session expired, route to login.
  - `403`: forbidden/restricted page or action state.
  - `409`: conflict state, especially records/workflows.
  - `422`: validation errors on forms.
  - `5xx`: operational error banner with request id.

Never log tokens, passwords, TSIG secrets, node credentials, private keys, or backup encryption keys in browser console output.

## Route Adaptation Order

### Phase 1: Restore Global API Foundation

1. Restore `.env.example`.
2. Restore `config.ts`.
3. Restore `client.ts`.
4. Restore `auth.tsx`.
5. Restore `queries.ts`.
6. Mount `AuthProvider` around the current route tree.
7. Replace local-only role source with backend actor permissions in API mode.
8. Keep `src/lib/role.tsx` as a mock-mode fallback and display helper only.

Validation:

```bash
make frontend-build
make frontend-lint
```

### Phase 2: Reconnect Read-Only Core Pages

Reconnect pages that can safely read live data:

| Page | Hooks/endpoints |
|---|---|
| Overview | `useOpsStatus`, `useMetricsSummary`, `useActiveAlerts` |
| Ops | ops status, diagnostics, metrics summary, alerts, acceptance runs |
| Zones | `useZones`, zone detail, `useZoneRecords` |
| Record search | records search/list endpoint |
| Nodes/fleet | `useNodes`, node health, config applies |
| Backups/support | backup list, support bundle list |
| Audit/security summary | audit integrity, compliance summary |

Keep current layout and cards; replace data sources and loading/error/empty states.

Validation:

```bash
make frontend-build
make frontend-api-smoke
```

### Phase 3: Reconnect Workflow and DNS Mutations

Reconnect guarded flows:

- Zone create/update/delete.
- Record create/update/delete.
- Change request create/submit/approve/reject/schedule/execute/rollback.
- Backup create/verify.
- Support bundle create.

Every mutation must:

- use `newIdempotencyKey()`
- show dangerous confirmation where applicable
- handle `403`, `409`, and `422`
- refresh relevant query cache after success

### Phase 4: Reconnect HA, Security, DNSSEC, Secure DNS

Reconnect foundation and advanced pages:

- Topology sites, validate/plan/apply status.
- Replication status/check.
- TSIG custody and rotation views.
- Deployment validation/plan/simulate.
- Security sessions, token report, break-glass, identity providers.
- DNSSEC status/plan/trust anchor.
- Secure DNS status/listeners/validation.

Default dangerous behavior should remain disabled in UI unless Manager status says the feature is enabled and the actor has the required permission.

### Phase 5: Correct Source Labels And Role Gates

- `SourceBadge` should be driven by actual query source/mode.
- Pages using fixture data should show `mock`.
- Pages using live Manager data should show `api`.
- Pages with mixed live/static sections should show `mixed`.
- Route/action visibility should use backend permissions in API mode.
- Local role switching should be visibly mock-only.

## Page-by-Page Reconnection Notes

| Page | Current state | Restore target |
|---|---|---|
| `/login` | local role/password form | API login in API mode, mock login in mock mode |
| `/overview` | fixture dashboard | ops status, backup freshness, node summary, alerts |
| `/dns-ops`, `/zones`, `/zones/$id`, `/records/search` | fixture DNS data | zones/records provider APIs |
| `/workflows`, `/requests`, `/requests/$id` | fixture request state | change request lifecycle APIs |
| `/fleet`, `/nodes`, `/nodes/$id` | fixture node state | node health/enrollment/config apply APIs |
| `/topology` | HA/static/mock presentation | topology health, replication, TSIG custody, deployment summaries |
| `/security-compliance`, `/security`, `/integrations` | static/security cards | compliance, sessions, tokens, identity, break-glass APIs |
| `/audit` | fixture audit | audit integrity/export/anchor APIs |
| `/backup-dr`, `/backups` | fixture backup/support | backup/restore/support APIs |
| `/ops` | foundation cards | ops diagnostics, alerts, acceptance APIs |
| `/dnssec` | static foundation | DNSSEC status/plan/trust anchor APIs |
| `/secure-dns` | static foundation | secure DNS status/listener validation APIs |
| `/release-uat` | static release demo | acceptance/RC validation summaries |

## Smoke Plan After Restore

Run in this order:

```bash
make frontend-build
make frontend-lint
make frontend-api-smoke
make fullstack-smoke
make rc-demo-smoke
make test
make lint
git diff --check
```

If Docker is unavailable, record the daemon error and run frontend-only checks plus static API/client tests.

## Acceptance Criteria For The Restore Slice

- Mock mode still works without backend.
- API mode login calls Manager and loads `/auth/me`.
- Sidebar and dangerous actions use backend permissions in API mode.
- Major read-only pages fetch live Manager data.
- Mutations use `Idempotency-Key`.
- `401`, `403`, `409`, and `422` are handled explicitly.
- Fixture-only sections are labeled as mock/static.
- No secrets are logged in browser console or bundled source.
- Frontend build/lint, frontend API smoke, fullstack smoke, and RC demo smoke pass.

## Current Verdict

The current Lovable UI should be treated as a visually complete mock shell, not an API-integrated console. The restore work should begin by reintroducing the `v0.22.0-rc1` API layer, then adapting the new route components to consume it without changing the UI design.

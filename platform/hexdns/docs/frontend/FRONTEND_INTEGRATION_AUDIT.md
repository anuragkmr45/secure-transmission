# Frontend Integration Readiness Audit

Scope: Slice 23 documentation-only audit. No files under `hexdns-console/` were modified.

Backend contract source:
- OpenAPI: `services/manager-api/openapi/openapi.yaml`
- Frontend contract notes: `docs/release/API_CONTRACT_FOR_FRONTEND.md`
- Golden fixtures: `docs/release/api-fixtures/*.json`

Frontend source reviewed:
- Routes: `hexdns-console/src/routes`
- App components: `hexdns-console/src/components/app`
- Mock types/data: `hexdns-console/src/lib/mock/types.ts`, `hexdns-console/src/lib/mock/data.ts`

## Current State

The Lovable console is visually broad enough for the backend surface, but it is not API-integrated. Pages import static data from `@/lib/mock/data`, use local state for mutations, and use local `toast`/`audit()` helpers instead of Manager API calls.

Existing frontend git status is not clean before this audit. Pre-existing dirty files include `bun.lock`, `package.json`, `SidebarNav.tsx`, `routeTree.gen.ts`, and several untracked route files. This audit did not edit them.

## Backend Contract Shape

All JSON API responses use the release-candidate envelope:

```json
{
  "data": {},
  "meta": {
    "requestId": "string",
    "timestamp": "RFC3339 timestamp"
  },
  "errors": []
}
```

Frontend integration should centralize envelope parsing, error handling, auth refresh/logout behavior, and idempotency key generation before page-specific work starts.

## Major Findings

1. No API client layer exists.
   The app needs a typed Manager API client, response envelope handling, auth token/session storage policy, request ID propagation, and standard error normalization.

2. Mock domain types diverge from backend fixtures.
   Examples:
   - Mock workflow status uses `pending`, `executed`; backend uses `pending_approval`, `executing`, `succeeded`, `rolled_back`.
   - Mock nodes use singular `role`; backend fixtures use `roles: []`.
   - Mock records use `value`; backend fixture uses `values: []`.
   - Mock zones use `type`; backend fixture uses `kind`.

3. RBAC is not wired.
   Sidebar navigation, buttons, tabs, and dangerous actions are always visible. The UI must use `GET /api/v1/auth/me` permissions and hide or disable actions by permission.

4. Mutations do not send idempotency keys.
   Backend mutation endpoints require `Idempotency-Key` for workflows, DNS changes, node operations, topology, backups/restores, security, audit anchors, DNSSEC, secure DNS, and deployment planning.

5. Dangerous actions are visually confirmed but not backend-safe yet.
   `ConfirmDangerDialog` exists and can be reused. Integration must pair it with backend preflight/risk/status checks and show disabled-by-default feature flags from `/api/v1/ops/status`.

6. Loading, error, pagination, and empty states are mostly local-only.
   `DataTable` has an empty row state, but pages need route loaders or query hooks for loading, stale data, 401/403/409, validation errors, and paginated/filterable results.

7. Some UI pages imply backend capabilities not currently exposed as direct list/update APIs.
   Notable examples are a rich audit event search table, editable global settings/branding, resolver policy editing, service logs, and user list/role-management screens.

8. DNSSEC and secure DNS are present in backend contract but not first-class pages.
   The resolver page shows secure DNS as “Coming soon”; zone details show DNSSEC as static disabled text. Dedicated state/actions are needed or these should be embedded intentionally in DNS Ops/Zone/Security pages.

## Recommended Integration Architecture

Create these frontend foundations before page wiring:

- `src/lib/api/client.ts`: fetch wrapper with base URL, auth header, envelope parsing, request ID capture, redacted error logging, and `Idempotency-Key` helper.
- `src/lib/api/types.ts`: OpenAPI-derived or fixture-aligned TypeScript types.
- `src/lib/auth/session.ts`: login, logout, current actor, permission helpers, session expiry handling.
- `src/lib/rbac.ts`: `can(permission)` and `canAny([...])` helpers.
- `src/lib/api/errors.ts`: backend error code mapping for 400/401/403/409/422/500.
- `src/lib/api/queries.ts`: route/query primitives for loading/error/empty states.
- `src/lib/api/mutations.ts`: mutation helpers that always require idempotency keys unless endpoint is read-only.

## Page Readiness Summary

| Page | Current readiness | Main blocker |
| --- | --- | --- |
| Overview | Layout ready | Needs ops/metrics/alerts aggregation and live auth context |
| DNS Ops | Layout partly ready | CRUD must become workflow request creation, not direct local mutation |
| Workflows | Layout ready | Status enums/actions need backend workflow model |
| Fleet/Nodes | Layout ready | Node detail needs health/config-apply/cert/apply result mapping |
| Topology | Visual shell ready | Needs topology/deployment/replication APIs and guarded apply flows |
| Security/Compliance | Broad shell ready | User/session/token/security endpoint mapping missing |
| Backup/DR | Broad shell ready | Backup/restore/support mutations and download handling missing |
| Observability/Ops | Shell ready | Needs ops status, diagnostics, metrics summary, active alerts, acceptance runs |
| Audit | Shell ready | Backend has integrity/export/anchor; interactive audit event search endpoint is unclear |
| Settings | Mostly static | Needs scope decision: backend settings API or read-only product config view |
| DNSSEC | Not first-class | Needs zone DNSSEC panel/actions |
| Secure DNS | Placeholder only | Needs policies/listeners/status panel/actions |

## Backend Gaps To Confirm

These may be intentional product limitations, but frontend integration needs an explicit decision:

- Is there a paginated/searchable `GET /api/v1/audit/events` endpoint, or should audit UI use export/integrity only?
- Is there a users list and role assignment API for the security page, or should user management stay out of the first frontend integration?
- Is resolver policy editable through topology/desired-state APIs, or should `/resolver` be read-only initially?
- Are global settings/branding editable through Manager API, or should settings show read-only version/config summaries?
- Should DNSSEC and secure DNS be standalone routes or embedded into Zone Detail / Resolver / Security pages?

## Readiness Verdict

The backend is ready to support frontend integration at the API-contract level. The frontend is ready at the navigation/layout/component level, but not at the data-access, RBAC, mutation safety, or type-alignment level.

The next slice should start with API client/auth/RBAC foundations, then wire read-only pages before enabling mutations.

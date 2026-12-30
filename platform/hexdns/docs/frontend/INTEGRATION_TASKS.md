# Frontend Integration Tasks

This is the recommended implementation order for the next frontend slice. It is intentionally staged so read-only integration lands before dangerous mutations.

## Phase 1: API, Auth, And RBAC Foundation

1. Add API client
   - Create a single fetch wrapper for `VITE_HEXDNS_API_BASE_URL` or equivalent.
   - Parse backend envelopes.
   - Preserve `meta.requestId`.
   - Redact authorization and token values from console/error logging.

2. Add auth/session state
   - Wire `/login` to `POST /api/v1/auth/login`.
   - Load current actor from `GET /api/v1/auth/me`.
   - Add logout via `POST /api/v1/auth/logout`.
   - Handle expired sessions and 401 redirects.

3. Add RBAC helpers
   - Implement `can(permission)` and route/action gates.
   - Filter `SidebarNav` by permissions.
   - Show read-only/disabled reasons for 403-prone actions.

4. Add idempotency helper
   - Generate UUID idempotency keys for every mutation.
   - Reuse a key while retrying the same submit/action.
   - Add tests around mutation helper behavior.

## Phase 2: Read-Only Contract Wiring

1. Overview
   - Wire ops status, metrics summary, alerts, nodes, workflows, backups, audit integrity.
   - Keep partial-card error handling.

2. DNS Ops read-only
   - Wire zones, zone detail, records, record search, provider health, replication status.
   - Replace mock record/zone shape.

3. Workflows read-only
   - Wire change request list/detail/diff/rollback plan.
   - Replace status/risk enums.

4. Fleet read-only
   - Wire nodes list/detail/health/config applies.
   - Replace node role model with `roles[]`.

5. Topology read-only
   - Wire topology summary, topology health, replication status, TSIG custody, deployment plan list if available.

6. Ops/security/backup/audit read-only
   - Wire ops status/diagnostics/alerts/acceptance runs.
   - Wire compliance summary/password policy/sessions/API token report/break-glass status.
   - Wire backup/support lists and audit integrity/anchors.

## Phase 3: Safe Mutations

1. Workflow mutations
   - Create request.
   - Submit request.
   - Approve/reject/cancel.
   - Schedule/unschedule.
   - Execute and rollback only when feature flags and permissions allow.

2. Backup/support mutations
   - Create backup.
   - Verify backup.
   - Generate restore plan.
   - Create support bundle.
   - Keep restore execution visibly blocked unless backend feature flag allows it.

3. Security mutations
   - Change password.
   - Revoke sessions.
   - Rotate/revoke API tokens.
   - Identity provider create/test if enabled.
   - Break-glass activation with strong confirmation and warnings.

4. Topology and deployment planning
   - Validate topology.
   - Create topology/deployment plan.
   - Simulate plan.
   - Keep topology apply blocked by default unless backend allows it.

5. DNSSEC and secure DNS
   - Add zone DNSSEC plan/validate/status actions.
   - Add secure DNS policies/listeners/status panels.
   - Keep enable/create actions disabled unless feature flags and permissions allow.

## Phase 4: UX Hardening

1. Add route-level loading and error boundaries.
2. Add empty states driven by API results.
3. Add field-level server validation rendering.
4. Add 409 conflict recovery messages.
5. Add request ID display in support/error drawers.
6. Add dangerous action confirmation phrases for:
   - zone delete
   - record delete
   - workflow execute
   - rollback
   - restore execution
   - topology apply
   - TSIG revoke/rotate
   - break-glass activation
   - DNSSEC enable/disable
   - secure DNS listener create

## Phase 5: Fixture And Contract Tests

1. Build component fixtures from `docs/release/api-fixtures/*.json`.
2. Add frontend tests for envelope parsing.
3. Add tests for permission-gated actions.
4. Add tests for idempotency headers on mutations.
5. Add tests for no secret values rendered from fixture data.
6. Add route smoke tests against fixture-backed mock server.

## Recommended Next Codex Prompt

Use this prompt for the actual frontend API integration slice:

```text
You are Codex working inside the `airgap_dns` repository.

Task: Frontend API integration foundation and read-only pages.

Do not redesign the Lovable Admin Console. Preserve existing visual layout and component style. Implement only data access, auth, RBAC visibility, type alignment, and read-only API wiring first.

Read:
- docs/frontend/FRONTEND_INTEGRATION_AUDIT.md
- docs/frontend/API_PAGE_MAPPING.md
- docs/frontend/MISSING_UI_GAPS.md
- docs/frontend/INTEGRATION_TASKS.md
- docs/release/API_CONTRACT_FOR_FRONTEND.md
- docs/release/api-fixtures/*.json
- services/manager-api/openapi/openapi.yaml
- hexdns-console/src/routes/**
- hexdns-console/src/components/app/**
- hexdns-console/src/lib/mock/**

Implement:
1. Add a typed Manager API client with envelope parsing, request ID capture, safe error handling, and auth header injection.
2. Wire login/logout/current actor using `/api/v1/auth/login`, `/api/v1/auth/logout`, and `/api/v1/auth/me`.
3. Add RBAC helpers and sidebar/action visibility gates.
4. Add idempotency-key helper for future mutations, but do not wire dangerous mutations yet.
5. Maintain API-mode coverage on overview, DNS ops/zones/records, workflows, fleet/nodes, topology, ops, backup/support, security/compliance, audit integrity, DNSSEC status, and secure DNS status using backend endpoints or RC fixtures for local development.
6. Preserve frontend styles and components; no redesign.
7. Add loading, error, empty, 401, 403, and 409 display states.
8. Do not expose secrets in UI logs, fixtures, or rendered pages.

Acceptance:
- Existing frontend build/lint/tests pass.
- Backend files are not changed unless API docs reveal a contract typo.
- Read-only pages can run against generated API fixtures or a live Manager API.
- Dangerous mutations remain unwired or disabled with clear feature/permission messaging.
- `git status --short -- hexdns-console` shows only intentional frontend integration changes.
```

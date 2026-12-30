# Missing UI Gaps

This file lists the concrete gaps that block safe frontend API integration.

## Critical Foundations

1. API client and auth state
   - No Manager API client exists.
   - No response envelope parser exists.
   - No auth session/token lifecycle is wired.
   - No 401/403/409 error policy is implemented.

2. Type replacement
   - Replace `src/lib/mock/types.ts` usage with OpenAPI/fixture-aligned types or adapters.
   - Required enum fixes:
     - workflow statuses: `draft`, `submitted`, `pending_approval`, `approved`, `rejected`, `cancelled`, `scheduled`, `executing`, `succeeded`, `failed`, `rollback_ready`, `rolled_back`
     - node roles: backend `roles[]`, including `auth-primary`, `auth-secondary`, `resolver`, `edge`, `manager`
     - zone field: backend `kind`, not mock `type`
     - records: backend `values[]`, not mock single `value`

3. RBAC visibility
   - Sidebar links are unconditional.
   - Mutation buttons are unconditional.
   - Dangerous actions do not check permission before opening confirmation dialogs.
   - Add a permission gate using `GET /api/v1/auth/me`.

4. Idempotency
   - Mutations currently call local state only.
   - Every backend mutation must generate and send `Idempotency-Key`.
   - Retries must reuse the same key for the same user intent.

5. Loading/error/empty states
   - Components have visual empty states but no API loading/error state model.
   - Add standard UI for 400 validation errors, 401 login expiry, 403 permission denial, 409 conflict/stale state, and backend disabled-by-config responses.

## Page-Level Gaps

### Overview

- Needs live aggregation from ops status, metrics summary, alerts, nodes, workflows, backups, and audit integrity.
- Current charts need metric history; backend fixture gives snapshot summaries.
- Needs partial failure handling so one failed card does not blank the page.

### DNS Ops, Zones, Records

- Current record drawer implies low-risk immediate apply; product model requires workflow unless explicitly using desired-state-only CRUD.
- Add clear distinction:
  - desired-state CRUD
  - change request submit
  - workflow execution
  - direct DNS apply disabled by default
- Add record value array support.
- Add DNSSEC tab/panel using zone DNSSEC endpoints.
- Add secure DNS status/listener panel or route.
- Resolver policy editing is not clearly backed by a dedicated API.

### Workflows

- Approval and execution are currently combined in the detail page.
- Need separate actions for submit, approve, reject, cancel, schedule, unschedule, execute, rollback, and run-due.
- Need approval summary/quorum UI.
- Need per-item diff, risk, execution result, and rollback result UI.
- Need stale-diff conflict display.
- Need feature flag banners for workflow execution/rollback disabled defaults.

### Fleet And Node Detail

- Node cards use mock CPU/memory/uptime/log data that is not present in the node list fixture.
- Need node health/config-apply detail adapters.
- “Download diagnostics”, “Drain”, “Rotate cert”, and “Stage upgrade” need backend support decisions or should be hidden.
- Logs tab has no backend endpoint.

### Topology

- Current page is mostly presentation.
- Need forms or panels for topology validation, plan, apply, versions, health, TSIG custody, replication SLO/history, failover, and deployment plans.
- Must never show TSIG raw secrets.
- Need topology apply disabled-by-default handling.

### Security And Compliance

- Current user/token/cert/secret panels are mock-only.
- Backend security endpoints cover policy, sessions, tokens, break-glass, identity providers, compliance, and audit integrity.
- Full user listing/role assignment API is not obvious in OpenAPI; avoid shipping UI that implies it.
- MFA is policy-only and disabled by default; show as compliance posture, not enrollment UX.

### Backup And DR

- Need actual backup create/verify/manifest/download flow.
- Restore plan can run while restore execution is disabled by default.
- Restore execution must require explicit confirmation and feature flag.
- Support bundle creation/download must warn about sanitized diagnostics and should show redaction status.

### Observability And Ops

- Current ops page is static.
- Needs live ops status, diagnostics, metrics summary, active alerts, and acceptance runs.
- `/metrics` is Prometheus text, not JSON; UI should use metrics summary for app display unless rendering raw metrics text.

### Audit

- Current page expects an interactive list of audit events.
- Backend OpenAPI lists integrity/export/anchor endpoints, but no paginated event search endpoint.
- Decide between:
  - implement audit table from a future `GET /api/v1/audit/events`
  - or change Audit page to integrity status, export, anchors, and verification.

### Settings

- Current settings page implies editable site/product/branding.
- Backend OpenAPI does not expose broad settings mutation endpoints.
- For RC integration, make this read-only from version/ops/diagnostics unless settings APIs are added.

## Component Gaps

| Component | Gap |
| --- | --- |
| `DataTable` | No built-in loading/error/pagination/sort state. |
| `ConfirmDangerDialog` | Good base; needs async pending state, backend error display, idempotency key persistence, and action-specific disabled reason. |
| `FormDrawer` | Needs server validation error rendering by field. |
| `SidebarNav` | Needs RBAC filtering and active hidden-route handling. |
| `TopBar` | Search is static; needs global search endpoint decision and user menu/logout. |
| `DiffViewer` | Should accept backend DNS diff/item diff shape. |
| `ApprovalTimeline` | Should accept backend approval summary/decision model. |
| `RiskBadge` | Should align exactly to backend `low`, `medium`, `high`, `critical`. |

## Backend Clarifications Needed Before Frontend Work

- Audit event browsing endpoint and filter contract.
- User list/role management endpoint scope.
- Resolver policy management source of truth.
- Settings/product branding scope.
- Whether deployment planning belongs under Topology or a separate route.
- Whether DNSSEC and secure DNS deserve standalone nav entries.


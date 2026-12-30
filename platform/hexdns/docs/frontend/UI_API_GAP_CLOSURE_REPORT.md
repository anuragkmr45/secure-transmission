# UI API Gap Closure Report

> Runtime update: Final certification on 2026-06-12 verified these UI API gap closures against a running Manager lab. It also tightened high-risk action visibility for DNS Operator, Auditor, and App Owner roles. See `docs/frontend/FINAL_FRONTEND_RUNTIME_CERTIFICATION.md`, `docs/frontend/CLIENT_SIDE_API_E2E_CERTIFICATION.md`, and `docs/frontend/PLAYWRIGHT_NETWORK_EVIDENCE.md` for the current API-mode UAT verdict and command evidence.

Date: 2026-06-11

Scope: fill missing frontend inputs, mutation calls, and state handling needed for the Manager API contract while preserving the latest Lovable UI design.

## Summary

The restored API layer now has concrete form/action coverage for the blocker and high-priority UI contract gaps:

- Auth/session API mode remains restored from the previous integration pass.
- Zones now have a backend-compatible create-zone dialog.
- Workflow now has a change-request builder with optional submit.
- Fleet now has a real enrollment-token form and node-disable API action.
- Topology now exposes validation, replication check, and TSIG rotation-plan actions.
- Backup/support/restore flows remain API-wired from the previous pass.
- Audit and compliance now expose export/report/anchor actions.
- Ops now runs acceptance checks through the Manager API.
- DNSSEC now exposes zone-scoped plan, validate, and trust-anchor export actions.
- Secure DNS now exposes listener planning and listener validation actions.

Mock mode remains available. API mutations use the restored `apiRequest` helper with `Idempotency-Key` where the backend contract requires it. Dangerous actions continue to use confirmations where already present.

## Files Updated

- `hexdns-console/src/routes/_app.zones.tsx`
- `hexdns-console/src/routes/_app.workflows.tsx`
- `hexdns-console/src/routes/_app.fleet.tsx`
- `hexdns-console/src/routes/_app.topology.tsx`
- `hexdns-console/src/routes/_app.ops.tsx`
- `hexdns-console/src/routes/_app.audit.tsx`
- `hexdns-console/src/routes/_app.security-compliance.tsx`
- `hexdns-console/src/routes/_app.dnssec.tsx`
- `hexdns-console/src/routes/_app.secure-dns.tsx`
- `hexdns-console/src/routes/_app.dns-ops.tsx`

## Closed Gaps

| Gap | Status | Evidence |
|---|---|---|
| Zone creation | Closed for UAT | `/zones` dialog posts `POST /api/v1/zones` with `name`, `type/kind`, `owner`, `defaultTtl`, and idempotency. |
| Record creation/edit/delete | Previously restored | Zone detail uses zone-scoped record mutations with idempotency and conflict/validation error toasts. |
| Workflow create/submit | Closed for UAT | `/workflows` dialog posts `POST /api/v1/change-requests` with `title`, `reason`, `ticketRef`, `zoneId/zoneName`, and `items`; optional submit calls `/submit`. |
| Workflow approve/reject/execute/rollback | Previously restored | Existing confirmation dialogs call backend endpoints with idempotency. |
| Node enrollment | Closed for UAT | `/fleet` dialog collects allowed roles, site, expiry, posts `POST /api/v1/nodes/enrollment-tokens`, and displays the one-time token only in-dialog. |
| Node disable | Closed for UAT | `/fleet` dangerous confirmation posts `POST /api/v1/nodes/{id}/disable` with idempotency. |
| Topology validation | Closed for UAT | `/topology` action calls `POST /api/v1/topology/validate`. |
| Replication check | Closed for UAT | `/topology` action calls `POST /api/v1/topology/replication/check` with source/target endpoints and idempotency. |
| TSIG rotation plan | Closed for UAT | `/topology` action calls `POST /api/v1/topology/tsig-keys/{id}/rotation-plan`; no raw secret is rendered. |
| Backup/support/restore plan | Previously restored | Backup and DR pages call backup, restore-plan, verify, and support-bundle APIs. |
| Audit export/anchor | Closed for UAT | `/audit` calls `POST /api/v1/audit/export` and `POST /api/v1/audit/anchor` with idempotency. |
| Compliance report/anchor | Closed for UAT | `/security-compliance` calls compliance report generation and local audit anchoring. |
| Ops acceptance | Closed for UAT | `/ops` calls `POST /api/v1/ops/acceptance/run` with idempotency. |
| DNSSEC plan/validate/trust anchor | Closed for UAT | `/dnssec` lets the operator select a zone and call plan, validate, and trust-anchor endpoints. |
| Secure DNS listener planning/validation | Closed for UAT | `/secure-dns` plans disabled listeners and validates existing listeners; certificate fields are file paths only. |

## Remaining Partial Areas

These are not blocker/high gaps for UAT, but they remain incomplete for production-grade operation:

- Zone import/export UI is still confirmation/navigation level only. Export endpoints exist; import endpoint strategy remains unclear.
- Bulk topology editors for sites, pools, clusters, failover event recording, and deployment plans are still not fully form-backed.
- TSIG key create/deprecate/revoke actions are not fully exposed; rotation-plan is wired.
- Security policy editors for password/session/token/break-glass/identity are still mostly read-only or static.
- Release/UAT route remains primarily a demo/runbook page; Manager acceptance can be run from `/ops`.
- Some list/detail pages still use mock fallback when API mode cannot fetch Manager data.

## Validation Results

| Command | Result | Notes |
|---|---|---|
| `make frontend-build` | PASS | Vite client and SSR builds completed. |
| `make frontend-lint` | PASS with warnings | 0 errors, 23 warnings. Warnings are existing Fast Refresh export warnings and hook dependency warnings. |
| `git diff --check` | PASS | No whitespace errors. |
| `make fullstack-smoke` | BLOCKED | Docker daemon unavailable: cannot connect to `/Users/anuragkumar/.docker/run/docker.sock`. |
| `make frontend-api-smoke` | BLOCKED | Manager API not running at `127.0.0.1:18080`; lab startup depends on Docker. |
| `make rc-demo-smoke` | BLOCKED | Docker daemon unavailable during `make lab-down`. |
| `make test` | BLOCKED | Backend tests run in Docker; daemon unavailable. |
| `make lint` | BLOCKED | Backend vet runs in Docker; daemon unavailable. |

## API/Mock Mode Status

- Mock mode remains default and continues to render current Lovable UI data.
- API mode uses the restored API config/client/auth/query layer.
- Mutations added in this pass call the Manager API only when `isApiMode()` is true.
- In mock mode, actions show explicit mock/no-state-change feedback where appropriate.
- API failures surface through `apiErrorMessage`, including 401, 403, 409, 422/400 mappings from the restored client.

## Role UI Status

The existing role provider remains active:

- API mode derives actor/role state from `/api/v1/auth/me`.
- Mock mode retains the development role selector.
- Sidebar-level role gating remains intact.
- Newly added dangerous actions rely on backend RBAC in API mode and visible confirmation/dialog warnings in the UI.

Remaining role gap: row-level and button-level permission hiding is not complete for every feature. Backend RBAC is still the enforcement layer.

## Secret Handling

- Enrollment token is displayed only in the enrollment dialog after creation.
- TSIG actions render metadata/rotation plan only; no raw TSIG secret field is exposed.
- Secure DNS certificate fields accept file paths only and reject PEM-like inline material.
- Audit/compliance/support actions request redacted outputs.
- No token/private-key logging was added.

## UAT Verdict

Frontend is UAT-ready for core operator flows once Docker/Manager lab is available for fullstack validation:

- UI builds.
- UI lints with no errors.
- Core blocker/high forms and mutation actions are now present.
- Mock mode works for demo continuity.
- API mode has restored client/auth/query plumbing and route-level mutation wiring.

Not production-GA ready from frontend perspective:

- Fullstack API smoke could not be completed in this environment.
- Several advanced HA/security/deployment editors remain partial/read-only.
- Button-level RBAC gating needs a focused hardening pass after UAT feedback.

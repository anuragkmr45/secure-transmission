# Frontend Required Inputs Matrix

> Superseded status note: This matrix captured the pre-closure audit state. The latest closure and hard browser API certification are documented in `UI_API_GAP_CLOSURE_REPORT.md`, `CLIENT_SIDE_API_E2E_CERTIFICATION.md`, `FEATURE_ROLE_API_COVERAGE_MATRIX.md`, and `PLAYWRIGHT_NETWORK_EVIDENCE.md`.

Status values:
- `COMPLETE`: current UI has the required fields and calls the Manager API.
- `API_READY`: current UI has the required fields and API wiring foundation, but the flow was not smoke-tested end to end.
- `PARTIAL`: current UI has some controls or confirmations, but required fields/API behavior are incomplete.
- `MISSING`: current UI has no meaningful flow for the backend contract.
- `MOCK_ONLY`: current UI renders fixture-backed data or local state only.
- `STATIC_ONLY`: current UI is an informational/planning surface with no API mutation wiring.
- `NEEDS_BACKEND_MAPPING`: backend endpoint exists, but the current UI has no restored API adapter. This applies globally until the deleted API layer is restored.

Summary:

| Status | Count |
|---|---:|
| `COMPLETE` | 0 |
| `API_READY` | 0 |
| `PARTIAL` | 2 |
| `MOCK_ONLY` | 17 |
| `STATIC_ONLY` | 11 |
| `MISSING` | 6 |
| Total flows checked | 36 |

All mutation flows currently need backend mapping because the API client, auth provider, API config, query hooks, and `.env.example` from `v0.22.0-rc1` are deleted in the current Lovable UI replacement.

| Area | Flow | Backend endpoint(s) | Required backend fields / headers | Current frontend fields | Status | Required fix |
|---|---|---|---|---|---|---|
| Auth | Login | `POST /api/v1/auth/login` | `username`, `password`; BFF rotates an opaque HttpOnly session cookie and retains bearer/session credentials server-side | Username, password, demo role selector; local only | `API_BFF` | API mode uses the same-origin BFF; the browser must not store or send a bearer token. Keep the demo role selector only in mock mode. |
| Auth | Current user / logout | `GET /api/v1/auth/me`, `POST /api/v1/auth/logout` | BFF session cookie; request id and CSRF proof for mutations | No active API auth provider | `API_BFF` | Refresh `/auth/me` through the BFF and revoke the server-side session on logout. |
| API Tokens | Create token | `POST /api/v1/auth/api-tokens` | name, scopes, expiry; `Idempotency-Key` | Security pages show fixture/static token state only | `MOCK_ONLY` | Add form, scope selection, expiry, one-time token display, and idempotency key. |
| API Tokens | Rotate/revoke token | `POST /api/v1/auth/api-tokens/{id}/rotate`, `/revoke` | token id, reason; `Idempotency-Key` | No real API mutation | `MOCK_ONLY` | Add confirm dialog and structured error handling. |
| DNS Zones | Create/update/delete zone | `POST /api/v1/zones`, `PATCH /api/v1/zones/{id}`, `DELETE /api/v1/zones/{id}` | zone name, kind/type, owner/site where applicable; reason/ticket where required; `Idempotency-Key`; delete confirmation | Zone routes are fixture-backed | `MOCK_ONLY` | Wire zone forms to API, include conflict/validation handling. |
| DNS Zones | Import/export zone | provider/export endpoints and zone import/export contract where available | zone id/name, provider, file/path/export action | No current import/export API flow | `MISSING` | Add explicit import/export UI only after backend endpoint mapping is selected. |
| DNS Records | Create/update/delete record | `POST /api/v1/zones/{id}/records`, `PATCH/DELETE /api/v1/records/{id}` | zone id/name, record name, type, TTL, values, owner, reason/ticket; `Idempotency-Key`; dangerous delete confirm | Some local validation/dialog surfaces, fixture-backed | `MOCK_ONLY` | Restore mutation hooks; map CNAME conflict, 409, and 422 errors. |
| DNS Records | Search records | `GET /api/v1/records/search` or records listing filters | query, type, zone id/name, owner filters | Fixture search | `MOCK_ONLY` | Wire filters to API and add loading/empty/error states. |
| Workflow | Create/update change request | `POST /api/v1/change-requests`, update endpoints | title, description/reason, ticket ref, zone, operation type, record payload; `Idempotency-Key` | Request/workflow views use fixture state | `MOCK_ONLY` | Add typed request builder and API mutation. |
| Workflow | Submit/cancel request | `POST /api/v1/change-requests/{id}/submit`, cancel endpoint | request id, reason; `Idempotency-Key` | Local buttons/dialogs only | `MOCK_ONLY` | Wire buttons to API and refresh request detail. |
| Workflow | Approve/reject | approval endpoints | request id, reason, actor context; `Idempotency-Key` | Fixture approval state | `MOCK_ONLY` | Add quorum/stale diff display from API response. |
| Workflow | Schedule/unschedule/run due | schedule endpoints | request id, scheduled time; `Idempotency-Key` | Fixture schedule state | `MOCK_ONLY` | Add date/time controls, conflict handling, and API mutation. |
| Workflow | Execute/rollback | execution and rollback endpoints | request id, rollback id/reason; `Idempotency-Key`; dangerous confirmation | Confirmation patterns exist, but no API call | `PARTIAL` | Wire to API and surface guarded-default failures clearly. |
| Nodes | Enrollment token create/revoke | `POST /api/v1/nodes/enrollment-tokens`, revoke endpoint | allowed roles, site, expiry; `Idempotency-Key`; one-time secret display | Fleet copy/demo style only | `MOCK_ONLY` | Add one-time token flow and ensure token is never logged. |
| Nodes | Node update/disable | node PATCH/disable endpoints | node id, status/roles/site; `Idempotency-Key`; confirmation | Fixture state | `MOCK_ONLY` | Wire to API and add disabled node warning state. |
| Nodes | Desired-state view/set | desired-state endpoints | node id, config version, signed state metadata, role assignment | No real desired-state API flow | `MISSING` | Add read view first; leave dangerous mutations gated. |
| Nodes | Health/config applies | node health/config apply endpoints | node id | Node detail route uses mock/foundation data | `MOCK_ONLY` | Wire detail cards to health/apply APIs. |
| Topology | Site create/edit/delete | topology site endpoints | name, slug, status, CIDRs, environment; `Idempotency-Key` | No real site editor | `MISSING` | Add site editor and validation feedback. |
| Topology | Validate/plan/apply | `/api/v1/topology/validate`, `/plan`, `/apply` | topology draft/version, warning override, deployment plan link; `Idempotency-Key` for apply | Planning/foundation presentation only | `STATIC_ONLY` | Wire validate/plan; keep apply hidden unless role/config permits. |
| Topology | Authoritative/resolver/edge pools | cluster/pool endpoints | pool name, site, members, roles; `Idempotency-Key` | No create/edit flow | `MISSING` | Add pool editor after topology API adapter returns normalized shapes. |
| Replication | Replication policy/check | zone replication endpoints and topology replication check | source, target, TSIG key id, mode, zone id; `Idempotency-Key` for checks that persist | Fixture topology/replication display | `MOCK_ONLY` | Wire status and check mutation; show lag/SLO states. |
| TSIG | Create/rotate/deprecate/revoke | TSIG endpoints | key name, algorithm, rotation policy; `Idempotency-Key`; no raw secret logging | Redacted/static displays only | `STATIC_ONLY` | Add lifecycle actions with strict redaction and confirmations. |
| Failover | Plan/simulate/record event | failover endpoints | site, failure target, reason, expected path; `Idempotency-Key` where persisted | Static/foundation only | `STATIC_ONLY` | Wire simulate first; hide record-event from non-admin roles. |
| Deployment | Profile/validate/plan/simulate/acceptance | deployment endpoints | inventory, bundle version, environment, acceptance gates; `Idempotency-Key` for plans/runs | Release/UAT route is static/demo | `STATIC_ONLY` | Add inventory upload/paste and API validation. |
| Security | Password/change/reset/policy | password policy and auth change/reset endpoints | policy fields, current/new password, target user id; `Idempotency-Key` for admin reset | Static compliance/security cards | `STATIC_ONLY` | Add secure forms, never echo passwords, handle lockout errors. |
| Security | Sessions/unlock/auth events | security session/auth event endpoints | session id, user id; `Idempotency-Key` for unlock/revoke | No complete flow | `MISSING` | Add admin session table and revoke/unlock actions. |
| Security | Break-glass | break-glass activate/deactivate/status | reason, TTL; `Idempotency-Key`; dangerous confirmation | Static status cards | `STATIC_ONLY` | Add activation flow only for Platform Admin and local-only warning. |
| Audit | Integrity/export/anchor | audit integrity/export/anchor endpoints | export format, anchor path/label; `Idempotency-Key` | Audit page fixture-backed | `MOCK_ONLY` | Wire status/export/anchor and show hash-chain proof. |
| Identity | Providers/group mapping | identity provider and group mapping endpoints | provider type/config, bind-test settings, group mappings; no bind password echo | Integrations page is static/foundation | `STATIC_ONLY` | Add provider validation UI; keep integrations disabled by default. |
| Compliance | Compliance report | compliance summary/report endpoints | report request/options; `Idempotency-Key` for generated report | Static compliance cards | `STATIC_ONLY` | Wire summary and report generation. |
| Backup | Create/verify backup | backup endpoints | kind, retention/encryption options; `Idempotency-Key` | Backup pages fixture-backed | `MOCK_ONLY` | Wire create/verify and encrypted-backup status. |
| Restore | Plan/execute/cancel restore | restore endpoints | backup id, dry-run, confirmation, `Idempotency-Key` | Some dangerous-action presentation exists | `PARTIAL` | Wire restore plan; keep execution blocked by default and explicit. |
| Support | Create/download support bundle | support bundle endpoints | sanitized flag/options; `Idempotency-Key` | Fixture-backed support data | `MOCK_ONLY` | Wire create/status/path display; preserve redaction checks. |
| DNSSEC | Plan/enable/disable/validate/trust anchor | DNSSEC zone endpoints | zone id, policy, key/rollover options; `Idempotency-Key` for enable/disable | DNSSEC route is foundation/static | `STATIC_ONLY` | Wire plan/status first; keep enable disabled by default. |
| Secure DNS | Policy/listener/validate/status | secure DNS endpoints | policy, listener protocol/ports, cert references; `Idempotency-Key` | Secure DNS route is foundation/static | `STATIC_ONLY` | Wire status/validate; keep DoT/DoH/DoQ disabled by default. |
| Release/UAT | Acceptance/RC status | ops acceptance and release fixtures/status | run options, artifact path, bundle status; `Idempotency-Key` for run | Release/UAT route is static/demo | `STATIC_ONLY` | Wire acceptance run and RC status once release endpoint strategy is finalized. |

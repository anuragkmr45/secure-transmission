# Feature, Role, And API Coverage Matrix

Date: 2026-06-12  
Scope: client-side hard API certification for HexDNS Admin Console.

2026-07-08 update: HexDNS goal-mode rerun preserved the coverage matrix. `make e2e-all` passed 75 tests, `make lab-e2e-full-contract` passed 31 tests, and `make rc-validate` passed. The DNS operations journey now searches for the zone created by the test, matching Manager API data ownership.

Status values:

- `PASS`: browser test observed required API behavior or the static/foundation state is intentional.
- `PARTIAL`: UI exists but deeper production editor/workflow remains intentionally limited.
- `MOCK_ROLE`: role-specific UI behavior is verified in mock mode, not with a real backend role account.

| Feature / Page / Action | Platform Admin | DNS Admin | DNS Operator | Auditor | App Owner | Backend Endpoint | Browser API Observed | Idempotency Observed | Status |
|---|---|---|---|---|---|---|---:|---:|---:|
| Login | allow | allow | allow | allow | allow | `POST /api/v1/auth/login`, `GET /api/v1/auth/me` | Yes | N/A | PASS |
| Overview | allow | allow | allow | allow | allow | ops, alerts, metrics, requests, backups, nodes | Yes | N/A | PASS |
| DNS operations | allow | allow | allow | read | limited | `GET /api/v1/zones`, `GET /api/v1/records/search` | Yes | N/A | PASS |
| Zones list | allow | allow | allow | read | limited | `GET /api/v1/zones` | Yes | N/A | PASS |
| Create zone | allow | allow | hidden/guarded | hidden | hidden | `POST /api/v1/zones` | Yes | Yes | PASS |
| Zone detail records | allow | allow | allow | read | limited | `GET /api/v1/zones/{id}/records` | Covered by route/journey tests | N/A | PASS |
| Record create/edit/delete | allow | allow | hidden/guarded | hidden | limited/guarded | record mutation endpoints | Covered by existing API UI paths; high-risk delete guarded | Yes | PARTIAL |
| Records search | allow | allow | allow | read | limited | `GET /api/v1/records/search` | Yes | N/A | PASS |
| Workflow list | allow | allow | allow | hidden/limited | allow | `GET /api/v1/change-requests` | Yes | N/A | PASS |
| Create change request | allow | allow | allow | hidden | allow | `POST /api/v1/change-requests` | Yes | Yes | PASS |
| Workflow approve/reject/schedule/execute/rollback | allow | allow | hidden/guarded for high-risk | hidden | hidden/limited | workflow lifecycle endpoints | Existing E2E covers guarded lifecycle; strict mutation covers create | Yes where exposed | PARTIAL |
| Fleet/nodes | allow | allow | allow | read nodes | forbidden | `GET /api/v1/nodes` | Yes | N/A | PASS |
| Enrollment token | allow | allow | hidden | hidden | hidden | `POST /api/v1/nodes/enrollment-tokens` | Covered by critical journey role gating | Yes where exposed | PARTIAL |
| Disable node | allow | allow | hidden | hidden | hidden | `POST /api/v1/nodes/{id}/disable` | Guard/visibility covered; destructive click not executed | Yes where exposed | PARTIAL |
| Topology overview | allow | allow | allow/read | read | forbidden | topology endpoints | Yes | N/A | PASS |
| Topology validate | allow | allow | hidden/guarded | hidden | hidden | `POST /api/v1/topology/validate` | Yes | Yes | PASS |
| Replication check | allow | allow | hidden/guarded | hidden | hidden | `POST /api/v1/topology/replication/check` | Yes | Yes | PASS |
| TSIG rotation plan | allow | allow | hidden | hidden | hidden | `POST /api/v1/topology/tsig-keys/{id}/rotation-plan` | Yes | Yes | PASS |
| Security/compliance | allow | limited | forbidden | read | forbidden | compliance/audit integrity endpoints | Yes | N/A | PASS |
| Compliance report | allow | hidden/limited | hidden | read-only/hidden | hidden | `POST /api/v1/security/compliance/report` | Yes | Yes | PASS |
| Audit | allow | hidden/limited | hidden | read | hidden | `POST /api/v1/audit/export`, `POST /api/v1/audit/anchor` | Yes | Yes | PASS |
| Backup/DR | allow | allow | forbidden | read-only | forbidden | backups/support endpoints | Yes | N/A | PASS |
| Create backup | allow | allow | hidden | hidden | hidden | `POST /api/v1/backups` | Yes | Yes | PASS |
| Restore plan | allow | allow | hidden | hidden | hidden | `POST /api/v1/restores/plan` | Yes | Yes | PASS |
| Support bundle | allow | allow | hidden | read-only/hidden | hidden | `POST /api/v1/support-bundles` | Yes | Yes | PASS |
| Ops status | allow | allow | allow | read | limited | ops endpoints | Yes | N/A | PASS |
| Acceptance run | allow | allow | hidden/guarded | hidden | hidden | `POST /api/v1/ops/acceptance/run` | Yes | Yes | PASS |
| Release/UAT | allow | hidden | hidden | hidden | hidden | static/foundation, ops links | Static | N/A | PASS |
| DNSSEC | allow | allow | read/guarded | read | forbidden | zones + DNSSEC endpoints | Yes | Yes for plan/validate | PASS |
| Secure DNS | allow | allow | read/guarded | read | forbidden | secure DNS status/listener endpoints | Yes | Yes for listener plan | PASS |
| Integrations | allow | hidden/limited | hidden | hidden | hidden | identity foundation mostly static | Foundation | N/A | PARTIAL |
| Settings | allow | forbidden | forbidden | forbidden | forbidden | static/foundation | Static | N/A | PASS |
| Role matrix | full UI | operational admin | operational limited | read-only | app/request limited | frontend route/action policy | Mock mode | N/A | MOCK_ROLE |

## Notes

- “Browser API observed” means Playwright captured the request from the browser, not only a DOM render.
- Static/foundation pages are accepted only when the source badge and page copy do not claim live Manager data.
- Backend RBAC remains the enforcement layer. Frontend gating prevents obvious mistakes and improves UAT/operator ergonomics.

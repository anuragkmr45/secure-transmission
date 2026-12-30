# Final Frontend-Server Parity Report

> Superseded runtime result: This 2026-06-11 parity report was source-level because Docker was unavailable. The 2026-06-12 runtime certification in `docs/frontend/FINAL_FRONTEND_RUNTIME_CERTIFICATION.md` supersedes the blocked runtime findings: Docker was available, Manager API mode was proven, and `make fullstack-smoke`, `make rc-demo-smoke`, and `make rc-validate` passed.

Date: 2026-06-11

Scope: final role-by-role verification of the latest Lovable Admin Console against the Manager API contract. No redesign or new feature work was performed during this verification pass.

## Executive Verdict

The frontend and server are aligned enough for source-level UAT review and mock-mode demo:

- Frontend build passes.
- Frontend lint passes with warnings only.
- API mode plumbing exists for auth, bearer sessions, request IDs, idempotency keys, structured errors, and mock fallback.
- Core operator routes have matching API-backed query/action surfaces or explicit documented limitations.
- Route/sidebar gating exists for Platform Admin, DNS Admin, DNS Operator, Auditor, and App Owner.
- Dangerous actions use confirmation dialogs where exposed.
- Secret scan passed.

Runtime fullstack parity is not fully certified in this environment:

- Docker daemon is unavailable, so lab-backed `fullstack-smoke`, `rc-demo-smoke`, `rc-validate`, and `lab-down` cannot complete.
- Manager API is not running on `127.0.0.1:18080`, so `frontend-api-smoke` cannot verify real login/API calls.

UAT verdict: conditionally UAT-ready for frontend review and mock-mode demo; real API-mode UAT requires rerunning the blocked fullstack commands with Docker/Manager available.

## Command Results

| Command | Result | Evidence |
|---|---|---|
| `make frontend-build` | PASS | Vite client and SSR builds completed. |
| `make frontend-lint` | PASS with warnings | 0 errors, 23 warnings. Warnings are Fast Refresh export warnings and hook dependency warnings. |
| `make fullstack-smoke` | BLOCKED | Docker daemon unavailable at `/Users/anuragkumar/.docker/run/docker.sock`. |
| `make frontend-api-smoke` | BLOCKED | Manager API not listening at `http://127.0.0.1:18080`. |
| `make rc-demo-smoke` | BLOCKED | Docker daemon unavailable during `make lab-down`. |
| `make rc-validate` | BLOCKED | API fixture generation and contract smoke passed, then Docker-backed `make fmt` failed because Docker is unavailable. |
| `make secret-scan` | PASS | `PASS secret scan found no high-confidence secrets`. |
| `git diff --check` | PASS | No whitespace errors. |
| `make lab-down` | BLOCKED | Docker daemon unavailable. |

## Role Matrix

| Role | Login/Auth | Sidebar Visibility | Page Access | Actions | Read-only/403 Behavior | Status |
|---|---|---|---|---|---|---|
| Platform Admin | API mode uses `/api/v1/auth/login` and `/api/v1/auth/me`; mock mode uses demo actor. | All sections visible. | All route prefixes allowed. | Full UI action surface shown. Backend remains authoritative. | Route guard permits all. | PASS source-level |
| DNS Admin | API actor roles map to `dns-admin`; mock selector can choose DNS Admin. | Command, DNS Operations, Workflow, Fleet, HA Topology, Backup & DR, Observability. | Operational/admin DNS routes allowed; Security/Release/Settings hidden. | DNS and workflow actions visible; security policy actions not in sidebar. | Hidden sections unavailable through sidebar; direct restricted routes render `ForbiddenPanel`. | PASS with limitation |
| DNS Operator | API actor roles map to `dns-operator`; mock selector can choose DNS Operator. | Command, DNS Operations, Workflow, Fleet, HA Topology, Observability. | No Backup & DR, Security, Release, Settings. | Some operational edit buttons may remain visible on allowed pages; backend RBAC enforces final denial. | Restricted routes render `ForbiddenPanel`. | PARTIAL action-level gating |
| Auditor | API actor roles map to `auditor`; mock selector can choose Auditor. | Command, DNS Operations, Security, Backup & DR, Observability. | Audit/compliance/backups/ops read surfaces allowed. | Mutation buttons on allowed pages are not universally hidden; backend RBAC enforces denial. | Restricted routes render `ForbiddenPanel`. | PARTIAL action-level read-only |
| App Owner | API actor roles map to `app-owner`; mock selector can choose App Owner. | Command, Workflow only. | Overview, requests, workflows. | Workflow request actions visible; topology/security/backup/fleet/settings hidden. | Restricted routes render `ForbiddenPanel`. | PASS source-level |

Role implementation evidence:

- `hexdns-console/src/lib/role.tsx`
- `hexdns-console/src/components/app/SidebarNav.tsx`
- `hexdns-console/src/components/app/AppShell.tsx`
- `hexdns-console/src/components/app/ForbiddenPanel.tsx`
- `hexdns-console/src/routes/login.tsx`

## Route Matrix

| Page | Route | Data Source | API/Mock Badge | Access/Gating | Verification |
|---|---|---|---|---|---|
| Login | `/login` | API login in API mode; demo role in mock mode. | N/A | Public route. | Build verified; runtime API blocked. |
| Overview | `/overview` | Ops, alerts, requests, backups, nodes hooks with mock fallback. | Mock in mock mode; source badge reflects mode. | Role-gated through Command section. | Source verified. |
| DNS Operations | `/dns-ops` | Zones/records hooks; buttons route to API-backed forms. | API in API mode, mock fallback in mock mode. | DNS roles and Auditor/App Owner according to `ROLE_ROUTES`. | Source verified. |
| Zones | `/zones`, `/zones/:id` | Zones and zone-records hooks. | API/mode-aware. | DNS roles and Auditor. | Create zone and record mutation source verified. |
| Records | `/records/search` | Records search hook. | API/mode-aware. | DNS roles and Auditor. | Source verified. |
| Workflow | `/workflows`, `/requests`, `/requests/:id` | Change request hooks. | API/mode-aware. | Workflow roles and App Owner. | Create/approve/reject/schedule/execute/rollback source verified. |
| Nodes/Fleet | `/fleet`, `/nodes`, `/nodes/:id` | Node hooks. | API/mode-aware. | Fleet roles. | Enrollment/disable source verified. |
| Topology / Replication / TSIG | `/topology` | Node/zone/topology health hooks plus fixture layout. | Still marked mock/foundation for layout realism. | Topology roles. | Validate, replication check, TSIG plan source verified. |
| Security/Compliance | `/security-compliance`, `/security`, `/integrations` | Compliance/audit hooks plus foundation panels. | Mixed/foundation. | Platform Admin/Auditor primarily. | Compliance report/anchor source verified. |
| Audit | `/audit` | Audit export hook. | Live/API in API mode. | Platform Admin/Auditor. | Export/anchor source verified. |
| Backup/DR/Support | `/backup-dr`, `/backups` | Backup/support hooks and API mutations. | Mixed; DR drills partly fixture. | Platform Admin/DNS Admin/Auditor. | Backup/support/restore plan source verified. |
| Observability/Ops | `/ops` | Ops status, metrics summary, alerts hooks. | Mixed; badge reflects mode. | Operational roles and Auditor. | Acceptance run source verified. |
| Release/UAT | `/release-uat`, `/setup` | Primarily UAT/demo/readiness content. | Live/foundation badge. | Platform Admin via sidebar; direct access role-gated. | Source verified; no runtime smoke. |
| Settings | `/settings`, `/settings/notices` | Settings UI foundation. | API badge. | Platform Admin only. | Source verified. |
| DNSSEC | `/dnssec` | DNSSEC status hook and zone-scoped actions. | Foundation. | DNS roles and Auditor. | Plan/validate/trust-anchor source verified. |
| Secure DNS | `/secure-dns` | Secure DNS status hook and listener actions. | Disabled/foundation. | DNS roles and Auditor. | Listener plan/validate source verified. |

## Endpoint Matrix

| Area | Backend Contract | UI Coverage | Status |
|---|---|---|---|
| Auth/session | `/api/v1/auth/login`, `/auth/me`, `/auth/logout` | Login page and `AuthProvider`. | API_READY, runtime blocked |
| Overview/Ops | `/api/v1/ops/status`, `/metrics-summary`, `/alerts/active` | Overview/Ops hooks. | API_READY |
| Zones/records | `/api/v1/zones`, `/zones/{id}/records`, `/records/search` | Zone list/detail/search and mutation forms. | API_READY |
| Workflow | `/api/v1/change-requests/*` | Create, submit, approve, reject, schedule, execute, rollback. | API_READY |
| Nodes/agents | `/api/v1/nodes`, enrollment tokens, disable | Fleet/nodes views and enrollment/disable actions. | API_READY |
| Topology/replication/TSIG | `/api/v1/topology/*`, replication check, TSIG rotation-plan | Status view and safe actions. | PARTIAL: layout still fixture-backed |
| Backup/support/restore | `/api/v1/backups`, `/restores/plan`, `/support-bundles` | Backup pages and DR support actions. | API_READY |
| Security/compliance/audit | compliance, audit integrity/export/anchor | Compliance and audit pages. | PARTIAL: policy editors remain foundation |
| Observability/acceptance | `/api/v1/ops/acceptance/run` | Ops acceptance button. | API_READY |
| DNSSEC | `/zones/{id}/dnssec/*` | Zone select, plan, validate, trust anchor. | API_READY foundation |
| Secure DNS | `/secure-dns/status`, listeners create/validate | Listener plan/validate. | API_READY foundation |
| Release/UAT | Acceptance/runbook status | Mostly static release surface; ops acceptance is wired. | PARTIAL |
| Settings/notices | Settings/notices surfaces | UI exists; detailed backend mapping not fully proven. | PARTIAL |

## Mutation Matrix

| Mutation | UI Location | Idempotency Key | Confirmation | Status |
|---|---|---:|---|---|
| Login | `/login` | N/A | N/A | API_READY |
| Logout | Top bar | Yes | No | API_READY |
| Create zone | `/zones` | Yes | Dialog validation | API_READY |
| Add/edit/delete record | `/zones/:id` | Yes | Delete confirm | API_READY |
| Create/submit change request | `/workflows` | Yes | Dialog validation | API_READY |
| Approve/reject/schedule/execute/rollback | `/workflows`, `/requests/:id` | Yes | Dangerous confirmations for high-impact actions | API_READY |
| Enrollment token | `/fleet` | Yes | Dialog, one-time token display | API_READY |
| Disable node | `/fleet` | Yes | Hostname confirmation | API_READY |
| Backup create/verify | `/backup-dr`, `/backups` | Yes | Confirmation on DR page | API_READY |
| Support bundle create | `/backup-dr` | Yes | Confirmation | API_READY |
| Restore plan | `/backup-dr`, `/backups` | Yes | Restore execution remains guarded | API_READY |
| Topology validate | `/topology` | N/A | Safe non-mutating action | API_READY |
| Replication check | `/topology` | Yes | Safe persisted check | API_READY |
| TSIG rotation plan | `/topology` | N/A | Dry-run plan; no raw secret | API_READY |
| Compliance report | `/security-compliance` | Yes | Safe report action | API_READY |
| Audit export/anchor | `/audit`, `/security-compliance` | Yes | Safe local/offline action | API_READY |
| Ops acceptance run | `/ops` | Yes | Safe local run | API_READY |
| DNSSEC plan/validate/trust-anchor | `/dnssec` | Plan/validate safe; no enable mutation exposed | Safe foundation action | API_READY |
| Secure DNS listener plan | `/secure-dns` | Yes | Listener remains disabled | API_READY |
| Secure DNS validate listener | `/secure-dns` | N/A | Safe validation | API_READY |

## API/Mock Mode Result

| Mode | Evidence | Result |
|---|---|---|
| Mock mode | `isMockMode`, source badge fallback, mock actor, demo role selector, mock fallback query data. | PASS source-level |
| API mode | `VITE_HEXDNS_API_MODE=api`, API base URL config, bearer token storage, request IDs, `/auth/me`, query hooks, idempotency helper. | PASS source-level; runtime blocked |

The source badge intentionally converts API/live labels to mock labels when the app is not in API mode.

## Secret Safety

Evidence:

- `make secret-scan` passed.
- Static frontend/source scan did not identify raw private keys, bearer tokens, TSIG secrets, DB passwords, or enrollment token constants.
- Enrollment token is held only in component state and displayed once.
- Secure DNS certificate fields reject PEM-like inline key material.
- TSIG UI shows metadata/rotation plan only; no raw secret field is present.

Status: PASS source-level.

## Remaining Limitations

High-priority runtime limitations:

- Docker is not running, so fullstack/lab/RC runtime proof is unavailable.
- Manager API is not running on `127.0.0.1:18080`, so real login/API smoke is unavailable.

Product/UI limitations:

- Button-level RBAC hiding is incomplete on some allowed pages; backend RBAC remains authoritative.
- Topology, release/UAT, integrations, and several security policy sections still contain foundation/static panels.
- Production-grade editors for TSIG create/deprecate/revoke, topology pools/sites, deployment plans, break-glass, sessions, token lifecycle, and identity providers are not fully exposed.
- Route-level 403 state is implemented; per-mutation 403s are surfaced as structured toasts rather than full-page forbidden states.
- Lint warnings remain, but there are no lint errors.

## UAT Recommendation

Go for internal UAT/demo only after rerunning these commands with Docker/Manager available:

```sh
make fullstack-smoke
make frontend-api-smoke
make rc-demo-smoke
make rc-validate
make lab-down
```

Current recommendation:

- Mock-mode UI demo: ready.
- Source-level frontend/server parity review: ready.
- Real API-mode UAT: blocked by local Docker/Manager availability, not certified by this run.
- Production GA: not ready; several advanced admin editors and runtime proofs remain incomplete.

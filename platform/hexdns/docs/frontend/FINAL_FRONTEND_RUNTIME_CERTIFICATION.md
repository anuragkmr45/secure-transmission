# Final Frontend Runtime Certification

Date: 2026-06-12  
Version under certification: `0.22.0-rc2`
Scope: latest Lovable Admin Console refresh, restored Manager API integration, UI API gap closure, and runtime validation against the lab Manager API.

## Executive Verdict

Real API-mode frontend UAT certification: PASS.

The latest Admin Console build is ready for internal real-API UAT against the Manager lab. Docker was available for this run, the Manager API was started, API-mode login and authenticated endpoints were proven, strict browser network contracts passed, frontend build/lint passed, fullstack smoke passed, RC demo smoke passed, and full `rc-validate` passed.

This is not a production-GA certification. Remaining limitations are documented below and are acceptable for internal UAT/demo.

## Environment

| Item | Result |
|---|---|
| Repo path | `/Users/anuragkumar/Desktop/airgap_dns` |
| Branch | `main` |
| RC tag | `v0.22.0-rc2` exists |
| Root remote | none configured |
| Nested frontend `.git` | not found |
| Docker | available; Docker 29.5.2, Compose v5.1.3 |
| Final container state | clean; `docker ps --format '{{.Names}}'` returned no containers |

## Commands Run

| Command | Result | Notes |
|---|---|---|
| `pwd` | PASS | Confirmed repository path. |
| `git status --short` | PASS | Dirty tree contains latest frontend work and frontend docs. |
| `git status --short -- hexdns-console` | PASS | Frontend source is dirty by design for this integration pass; no `node_modules` or `dist` tracked. |
| `find hexdns-console -maxdepth 3 -name .git -type d -print` | PASS | No nested Lovable Git repo found. |
| `docker --version` | PASS | Docker CLI available. |
| `docker compose version` | PASS | Compose available. |
| `docker info` | PASS with Docker socket access | Docker daemon reachable. |
| `make frontend-build` | PASS | Client and SSR builds completed. Non-fatal chunk-size and third-party SSR warnings remain. |
| `make frontend-lint` | PASS with warnings | 0 errors, 23 warnings. Warnings are Fast Refresh export and hook dependency warnings. |
| `git diff --check` | PASS | No whitespace errors. |
| `make lab-down` | PASS | Cleaned lab before/after validation. |
| `docker compose -f deploy/lab/docker-compose.yml --profile manager --profile ha down` | PASS | No remaining manager/HA services. |
| `make lab-up` | PASS | Started base DNS lab. |
| `docker compose -f deploy/lab/docker-compose.yml --profile manager up -d` | PASS | Started Manager profile for runtime API certification. |
| `make frontend-api-smoke` | PASS | API-mode frontend build passed; authenticated checks skipped by script because no smoke token was provided. |
| `make fullstack-smoke` | PASS | Bootstrapped/logged in, checked authenticated Manager endpoints, and built frontend in API mode. |
| `make e2e-api-contract` | PASS | 19 browser network contract tests passed. |
| `make e2e-mutation-contract` | PASS | 3 browser mutation/idempotency tests passed. |
| `make e2e-role-matrix` | PASS | 6 role visibility/action gating tests passed. |
| `make e2e-mock-contract` | PASS | Mock mode passed with no Manager API calls. |
| `make e2e-route-crawler` | PASS | Authenticated route crawler passed. |
| `make e2e-no-secrets` | PASS | Rendered browser no-secret scan passed. |
| `make e2e-full-contract` | PASS | 31 aggregate strict contract tests passed. |
| `make lab-e2e-full-contract` | PASS | Clean lab start, 31 strict contract tests, cleanup. |
| Manual authenticated API smoke | PASS | Login plus core endpoint checks listed below. |
| `make test` | PASS | Manager and agent tests passed. |
| `make lint` | PASS | Manager and agent `go vet` passed. |
| `make rc-demo-smoke` | PASS | Demo/UAT smoke path completed. |
| `make rc-validate` | PASS | Full RC validation completed, including lab, HA, security, release, frontend, bundle, and scan checks. |
| `make secret-scan` | PASS | No high-confidence secrets found. |
| `make bundle-secret-scan` | PASS | No high-confidence secrets found in `.hexdns-airgap-bundles/hexdns-airgap-a406cde`. |

## API Endpoint Smoke Results

Authenticated Manager API checks were run after bootstrap/login without printing the bearer token.

| Endpoint | Result |
|---|---|
| `POST /api/v1/auth/bootstrap` and `POST /api/v1/auth/login` | PASS |
| `GET /api/v1/auth/me` | PASS |
| `GET /api/v1/ops/status` | PASS |
| `GET /api/v1/zones` | PASS |
| `GET /api/v1/records/search` | PASS |
| `GET /api/v1/change-requests` | PASS |
| `GET /api/v1/nodes` | PASS |
| `GET /api/v1/topology/health` | PASS |
| `GET /api/v1/topology/replication-status` | PASS |
| `GET /api/v1/backups` | PASS |
| `GET /api/v1/support-bundles` | PASS |
| `GET /api/v1/security/compliance/summary` | PASS |
| `GET /api/v1/audit/integrity/status` | PASS |
| `GET /api/v1/secure-dns/status` | PASS |
| `GET /api/v1/zones/{id}/dnssec` | PASS |

## Route Matrix

| Route | Runtime/API Status | Notes |
|---|---|---|
| `/login` | PASS | API mode calls Manager login; mock mode retains demo role selector. |
| `/overview` | PASS | Uses ops/status, alerts, backups, nodes, and workflow query hooks with mock fallback. |
| `/dns-ops` | PASS | Uses zone and record query hooks; routes to API-backed DNS work surfaces. |
| `/zones` | PASS | Zone list and create-zone mutation are API-backed in API mode. |
| `/zones/$id` | PASS | Zone records and add/edit/delete record flows are API-backed. |
| `/records/search` | PASS | Record search is API-backed with mock fallback. |
| `/workflows` | PASS | Change request create/submit/lifecycle actions are API-backed. |
| `/requests` and `/requests/$id` | PASS | Request list/detail and approval/rollback actions are API-backed. |
| `/fleet`, `/nodes`, `/nodes/$id` | PASS | Node data, enrollment token creation, and high-risk actions are API-gated. |
| `/topology` | PASS with foundation limitations | Topology health/replication/TSIG status and safe actions are API-backed; complex topology editing remains a documented future UI gap. |
| `/security-compliance`, `/security`, `/integrations` | PASS with foundation limitations | Compliance/audit/security surfaces are API-aware; full policy editors remain future work. |
| `/audit` | PASS | Audit export and anchoring actions are API-backed. |
| `/backup-dr`, `/backups` | PASS | Backup, verify, restore plan, and support bundle actions are API-backed. |
| `/ops` | PASS | Ops status, diagnostics, alerts, metrics summary, and acceptance run actions are API-backed. |
| `/release-uat` | PARTIAL | Release/UAT route is primarily a runbook/readiness surface; acceptance can be run from `/ops`. |
| `/dnssec` | PASS foundation | Zone-scoped DNSSEC status, plan, validate, and trust-anchor actions are wired. |
| `/secure-dns` | PASS foundation | Secure DNS status, listener plan, and validation are wired; transports remain disabled by default. |
| `/settings` and `/settings/notices` | PASS foundation | Platform-admin-only settings surfaces build and route-gate correctly. |

## Role And Action Gating Matrix

Backend RBAC remains authoritative. This pass fixed high-risk button-level UI leaks so users do not see obvious dangerous actions they should not use.

| Role | Sidebar/Page Access | Dangerous Actions | Runtime Certification |
|---|---|---|---|
| Platform Admin | Full UI | Visible where applicable with confirmations. | PASS |
| DNS Admin | DNS, workflow, fleet, topology, backup/DR, ops. Limited security. | Operational actions visible; security policy actions restricted. | PASS |
| DNS Operator | Operational DNS/fleet/topology/ops views. No security/restore/settings. | Execute, rollback, destructive node, restore, TSIG, secure-DNS mutation, and acceptance-style actions are hidden unless allowed. | PASS for high-risk gating |
| Auditor | Read-only audit/compliance/ops/backups. | Mutating audit/compliance/backup/ops buttons hidden. | PASS for high-risk read-only gating |
| App Owner | Own request/record-oriented surfaces only. | System, topology, backup restore, node management, security, and settings actions hidden or route-forbidden. | PASS |

## Mutation And Idempotency Matrix

| Mutation | UI Location | Idempotency Key | Confirmation / Guard |
|---|---|---:|---|
| Login/logout | `/login`, top bar | logout uses API mutation helper | Login errors are structured; logout does not log token. |
| Create zone | `/zones` | Yes | Form validation. |
| Add/edit/delete record | `/zones/$id` | Yes | Delete confirmation. |
| Create/submit change request | `/workflows` | Yes | Form validation. |
| Approve/reject/schedule/execute/rollback | `/workflows`, `/requests/$id` | Yes | High-impact confirmations and role gating. |
| Enrollment token create | `/fleet` | Yes | Dialog-gated; one-time token shown only after creation. |
| Disable node | `/fleet` | Yes | Dangerous confirmation. |
| Backup create/verify | `/backup-dr`, `/backups` | Yes | Role-gated; confirmation where exposed. |
| Restore plan | `/backup-dr`, `/backups` | Yes | Restore execution remains disabled/guarded. |
| Support bundle create | `/backup-dr` | Yes | Role-gated. |
| Audit export/anchor | `/audit`, `/security-compliance` | Yes | Role-gated. |
| Compliance report | `/security-compliance` | Yes | Role-gated. |
| Ops acceptance run | `/ops` | Yes | Role-gated. |
| Replication check | `/topology` | Yes | Role-gated. |
| TSIG rotation plan | `/topology` | Yes | Role-gated; no raw secret display. |
| DNSSEC plan/validate/trust-anchor | `/dnssec` | Safe actions | DNSSEC enable/disable not exposed in this UI pass. |
| Secure DNS listener plan/validate | `/secure-dns` | Yes where mutation persists | Role-gated; certificate material is path-only. |

## API And Mock Mode

| Mode | Result | Evidence |
|---|---|---|
| Mock mode | PASS | `.env.example` defaults to mock mode; mock actor/role selector remains; mock fallback is explicit. |
| API mode | PASS | `make frontend-api-smoke`, `make fullstack-smoke`, manual login/API checks, and `make rc-validate` passed. |
| Mode labeling | PASS with limitation | Source badges are mode-aware. Some foundation panels still label planned/mock portions explicitly. |

## Secret Safety

| Check | Result |
|---|---|
| Frontend source raw-secret scan | PASS; only a commented placeholder database URL pattern in `config.server.ts` was found. |
| `make secret-scan` | PASS |
| `make bundle-secret-scan` | PASS |
| Token logging review | PASS; API client does not log bearer tokens or credentials. |
| Generated artifacts tracked | PASS; `node_modules` and `dist` are not tracked. |

## RC Validation Highlights

`make rc-validate` passed and included:

- API contract fixture generation and contract smoke.
- Backend fmt/test/lint/build.
- Frontend build/lint.
- Offline bundle creation and verification.
- DNS, workflow, rollback, agent, secure-agent, service-health, secure-DNS, backup, restore-plan, support-bundle, observability, acceptance, installer acceptance, security, audit, compliance, identity, audit-anchor, encrypted-backup smokes.
- HA DNS, real zone replication, TSIG transfer, failover, IXFR, DNSSEC, production HA validation, deployment plan, HA runbook, and HA installer planning smokes.
- Fullstack smoke.
- RC demo smoke.
- Secret scans.

## Remaining Limitations

- `frontend-api-smoke` authenticated checks are skipped unless `HEXDNS_SMOKE_TOKEN` is provided; fullstack and manual API smokes covered authenticated checks instead.
- Lint still reports warnings, not errors: Fast Refresh export warnings and selected hook dependency warnings.
- Some pages remain foundation/partial by design: production topology editors, full security policy editors, release/UAT execution dashboard, and deep settings forms.
- DNSSEC and secure DNS transports remain disabled/foundation features by default.
- Frontend role gating is a UX safety layer; server RBAC remains the enforcement source of truth.
- Real multi-role backend login is not certified because the current Manager API does not expose a safe E2E user-provisioning workflow. Role UI coverage is mock-mode; API network coverage uses the lab Platform Admin actor.
- Production GA is not certified by this frontend runtime pass.

## UAT Recommendation

Internal real API-mode UAT/demo: GO.

Production GA: NO-GO. Keep GA blocked until browser-level route/e2e coverage, remaining foundation editors, production hardening, and operator acceptance criteria are completed.

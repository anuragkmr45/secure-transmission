# API Page Mapping

This mapping aligns current frontend routes to backend OpenAPI endpoints and release-candidate fixtures. It is intentionally implementation-facing.

## Cross-Cutting Rules

| Concern | Frontend requirement |
| --- | --- |
| Auth | Use `POST /api/v1/auth/login`, `POST /api/v1/auth/logout`, `GET /api/v1/auth/me`. Redirect unauthenticated users to `/login`. |
| Envelope | Parse `{ data, meta, errors }` consistently. Show `meta.requestId` in error details. |
| RBAC | Gate route visibility and actions from permissions returned by `auth/me`. |
| Idempotency | Generate `Idempotency-Key` for every mutation listed below. Store per-submit key while retrying one action. |
| Safety flags | Read `/api/v1/ops/status` and surface disabled defaults for direct DNS apply, workflow execution/rollback, restore, topology apply, DNSSEC, and secure DNS. |
| Errors | Treat 401 as reauth, 403 as permission denial, 409 as conflict/state transition/stale diff, 400/422 as validation. |

## Login And Setup

| Route | Current source | Backend endpoints | RBAC | Gaps |
| --- | --- | --- | --- | --- |
| `/login` | `login.tsx` local submit | `POST /api/v1/auth/login`, `GET /api/v1/auth/me` | Public login | Replace mock navigation with real login, error states, lockout messaging, session storage, logout. |
| `/setup` | Static wizard | `POST /api/v1/auth/bootstrap`, `/api/v1/version`, `/api/v1/ops/status` | Bootstrap/system guarded | Wizard steps exceed backend bootstrap scope; decide whether setup remains first-admin only or becomes installer guidance. |

## Overview

| Item | Mapping |
| --- | --- |
| Route | `/overview` |
| Current source | `kpi`, `queryVolume`, `responseCodes`, `auditEvents`, `alerts` mocks |
| Endpoints | `GET /api/v1/ops/status`, `GET /api/v1/ops/metrics-summary`, `GET /api/v1/ops/dns/query-volume`, `GET /api/v1/ops/dns/response-codes`, `GET /api/v1/ops/dns/cache`, `GET /api/v1/ops/dns/data-quality`, `GET /api/v1/ops/alerts/active`, `GET /api/v1/zones`, `GET /api/v1/records/search`, `GET /api/v1/change-requests`, `GET /api/v1/nodes`, `GET /api/v1/backups`, `GET /api/v1/audit/integrity/status` |
| Fixture coverage | `ops-status.json`, `observability-metrics-summary.json`, `zones-list.json`, `records-list.json`, `workflows-list.json`, `nodes-list.json`, `backups-list.json`, `audit-integrity-status.json` |
| RBAC | `ops:read`; optional sections by `zones:read`, `records:read`, `requests:read`, `nodes:read`, `backups:read`, `audit:read` |
| Loading/error/empty | Skeleton metrics, partial-card errors, empty alerts, stale timestamp from `meta.timestamp` |
| Gaps | Query-volume chart needs metric history; current metrics summary appears snapshot-oriented. |

## DNS Ops

| Item | Mapping |
| --- | --- |
| Routes | `/dns-ops`, `/zones`, `/zones/$id`, `/records/search`, `/resolver` |
| Current source | `zones`, `records`, local validators, local resolver state |
| Read endpoints | `GET /api/v1/zones`, `GET /api/v1/zones/{id}`, `GET /api/v1/zones/{id}/records`, `GET /api/v1/records/search`, `GET /api/v1/search/records`, `GET /api/v1/dns/provider/health`, `GET /api/v1/dns/provider/zones`, `GET /api/v1/zones/{id}/replication-status`, `GET /api/v1/zones/{id}/dnssec`, `GET /api/v1/secure-dns/status` |
| Mutation endpoints | Prefer `POST /api/v1/change-requests` then submit/approve/execute for DNS mutations. Direct `POST /api/v1/zones`, `PATCH /api/v1/zones/{id}`, `DELETE /api/v1/zones/{id}`, `POST /api/v1/zones/{id}/records`, `PATCH /api/v1/records/{id}`, `DELETE /api/v1/records/{id}` are desired-state only and must not imply live DNS apply. |
| Idempotency | Required for all create/update/delete and change-request mutations. |
| RBAC | Read: `zones:read`, `records:read`, `dns:plan`. Write: `requests:write`, `zones:write`, `records:write`. Live execution: `dns:apply`. |
| Dangerous confirmations | Record delete, zone delete, NS/SOA/delegation changes, DNSSEC enable/disable, secure DNS listener create/validate, strict resolver policy changes. |
| Loading/error/empty | Table loading rows, “no zones”, “no records”, provider unhealthy banner, 409 conflict for stale workflow execution. |
| Gaps | Mock direct low-risk apply must be replaced with change-request flow. Resolver policy edit API is unclear; topology/desired-state may be the correct backend model. Record type/value shape needs `values[]` support. |

## Workflows

| Item | Mapping |
| --- | --- |
| Routes | `/workflows`, `/requests`, `/requests/$id` |
| Current source | `changeRequests` mock |
| Read endpoints | `GET /api/v1/change-requests`, `GET /api/v1/change-requests/{id}`, `GET /api/v1/change-requests/{id}/diff`, `GET /api/v1/change-requests/{id}/rollback-plan`, `GET /api/v1/change-requests/scheduled` |
| Mutation endpoints | `POST /api/v1/change-requests`, `POST /api/v1/change-requests/{id}/submit`, `/approve`, `/reject`, `/cancel`, `/schedule`, `/unschedule`, `/execute`, `/rollback`, `POST /api/v1/change-requests/run-due` |
| Idempotency | Required for create, submit, approve/reject/cancel, schedule/unschedule, execute, rollback, run-due. |
| RBAC | Read `requests:read`; create/update `requests:write`; approve `approvals:approve`; execute/rollback/run-due `dns:apply`. |
| Dangerous confirmations | Approve critical, execute, rollback, cancel scheduled request, run due scheduled requests. |
| Loading/error/empty | Queue empty states per status, approval quorum summary, 409 invalid transition/stale diff, execution disabled by config. |
| Gaps | Mock statuses must be replaced by backend statuses. Detail page currently approves and executes in one action; backend separates approval quorum and execution. Need per-item execution/rollback result UI. |

## Fleet And Nodes

| Item | Mapping |
| --- | --- |
| Routes | `/fleet`, `/nodes`, `/nodes/$id` |
| Current source | `nodes` mock, static metrics/logs/cert data |
| Read endpoints | `GET /api/v1/nodes`, `GET /api/v1/nodes/{id}`, `GET /api/v1/nodes/{id}/health`, `GET /api/v1/nodes/{id}/desired-state`, `GET /api/v1/nodes/{id}/config-applies`, `GET /api/v1/nodes/enrollment-tokens` |
| Mutation endpoints | `POST /api/v1/nodes/enrollment-tokens`, `DELETE /api/v1/nodes/enrollment-tokens/{id}`, `PATCH /api/v1/nodes/{id}`, `POST /api/v1/nodes/{id}/disable`, `POST /api/v1/nodes/{id}/desired-state` |
| Idempotency | Required for token create/revoke, node update/disable, desired-state set. |
| RBAC | Read `nodes:read`; health `nodes:health_read`; enrollment `nodes:enroll`; writes `nodes:write`; desired-state `nodes:desired_state`; disable `nodes:disable`. |
| Dangerous confirmations | Disable node, overwrite desired state, rotate/revoke enrollment token, any future drain action. |
| Loading/error/empty | Fleet empty state, offline/stale heartbeat banners, cert expiry warnings, config apply failure cards. |
| Gaps | Detail page has “Download diagnostics”, “Drain”, “Rotate cert”, “Stage upgrade” actions without matching UI integration. Logs are not a current backend API. Node mock `role` must become backend `roles[]`. |

## Topology And HA

| Item | Mapping |
| --- | --- |
| Route | `/topology` |
| Current source | Static topology cards plus `nodes`/`zones` mocks |
| Read endpoints | `GET /api/v1/topology`, `/topology/sites`, `/topology/health`, `/topology/versions`, `/topology/authoritative-clusters`, `/topology/resolver-pools`, `/topology/edge-pools`, `/topology/replication-status`, `/topology/replication/history`, `/topology/replication/slo`, `/topology/tsig-keys`, `/topology/tsig-keys/custody-status`, `/topology/tsig-keys/rotation-due`, `/topology/failover/events`, deployment plan endpoints |
| Mutation endpoints | Site/cluster/pool creates/updates, `POST /api/v1/topology/validate`, `/plan`, `/apply`, replication checks, TSIG create/rotate/deprecate/revoke, failover plan/simulate/record-event, deployment validate/plan/simulate/acceptance/cancel |
| Idempotency | Required for every topology, replication check, TSIG, failover record, and deployment mutation. |
| RBAC | `topology:read/write/apply/failover/tsig_read/tsig_write`, `deployments:read/plan/simulate/acceptance/cancel`. |
| Dangerous confirmations | Topology apply, TSIG rotation/revoke, failover event record, production deployment acceptance/cancel. |
| Loading/error/empty | No topology configured, validation warning/fail results, replication unknown, topology apply disabled. |
| Gaps | Current topology page has no forms/plan/validation panels. Deployment planning and HA runbook concepts are absent. Must guarantee TSIG secret redaction in UI. |

## Security And Compliance

| Item | Mapping |
| --- | --- |
| Routes | `/security-compliance`, `/security` |
| Current source | Static users/tokens/secrets/compliance mock |
| Read endpoints | `GET /api/v1/security/compliance/summary`, `GET /api/v1/security/password-policy`, `GET /api/v1/security/sessions`, `GET /api/v1/security/api-token-report`, `GET /api/v1/security/break-glass/status`, `GET /api/v1/security/identity/providers`, `GET /api/v1/audit/integrity/status`, `GET /api/v1/topology/tsig-keys/custody-status` |
| Mutation endpoints | `PATCH /api/v1/security/password-policy`, `POST /api/v1/auth/change-password`, `POST /api/v1/security/users/{id}/reset-password`, `DELETE /api/v1/security/sessions/{id}`, `POST /api/v1/auth/api-tokens`, `/rotate`, `/revoke`, break-glass activate/deactivate, identity provider create/test, group mapping validate, compliance report |
| Idempotency | Required for policy changes, password reset/change, session revoke, token create/rotate/revoke, break-glass, identity provider create/test, reports. |
| RBAC | `security:read/write`, `audit:read`, `topology:tsig_read`, `settings:read` where applicable. |
| Dangerous confirmations | Break-glass activate, API token revoke/rotate, password reset, session revoke, TSIG revoke, identity provider changes. |
| Loading/error/empty | Compliance warning state, no sessions, no API tokens, provider test failed, disabled-by-default MFA/LDAP/OIDC explanation. |
| Gaps | Backend exposes security policy/report endpoints, but user list/role assignment endpoints are not visible in OpenAPI. Security page should avoid implying full IAM administration until endpoints exist. |

## Backup And Disaster Recovery

| Item | Mapping |
| --- | --- |
| Routes | `/backup-dr`, `/backups` |
| Current source | `backups` mock plus static restore/support/offline data |
| Read endpoints | `GET /api/v1/backups`, `/backups/{id}`, `/backups/{id}/manifest`, `/backups/{id}/download`, `GET /api/v1/restores`, `/restores/{id}`, `GET /api/v1/support-bundles`, `/support-bundles/{id}`, manifests/downloads |
| Mutation endpoints | `POST /api/v1/backups`, `POST /api/v1/backups/{id}/verify`, `POST /api/v1/restores/plan`, `POST /api/v1/restores`, `POST /api/v1/restores/{id}/cancel`, `POST /api/v1/support-bundles` |
| Idempotency | Required for backup create/verify, restore plan/create/cancel, support bundle create. |
| RBAC | Backups/restores `backups:read/write`; support bundles `support:read/write`; artifacts `artifacts:read`. |
| Dangerous confirmations | Restore execution, restore cancel, backup delete if ever exposed, support bundle download warning if it contains operational detail. |
| Loading/error/empty | No backups, restore disabled by config, verification failed, bundle generation running. |
| Gaps | Download streaming/file-path behavior must be implemented in UI. Restore execution must be visibly blocked by default unless ops status says enabled. |

## Observability And Ops

| Item | Mapping |
| --- | --- |
| Route | `/ops` |
| Current source | Static alerts/acceptance/services arrays |
| Read endpoints | `GET /api/v1/ops/status`, `/ops/diagnostics`, `/ops/metrics-summary`, `/ops/dns/query-volume`, `/ops/dns/response-codes`, `/ops/dns/cache`, `/ops/dns/data-quality`, `/ops/alerts/active`, `/ops/acceptance/runs`, `/ops/acceptance/runs/{id}`, `/metrics` |
| Mutation endpoints | `POST /api/v1/ops/acceptance/run` |
| Idempotency | Required for acceptance run. |
| RBAC | `ops:read/write`, `diagnostics:read/write`. `/metrics` may be public or auth-gated by config. |
| Dangerous confirmations | Run acceptance if it triggers expensive smoke-like checks; diagnostics download if included later. |
| Loading/error/empty | No active alerts, no acceptance runs, diagnostics redacted warning, metrics disabled/auth-required. |
| Gaps | Current panels are static. Need active alert names, acceptance run result drilldown, and metrics excerpts from backend. |

## Audit

| Item | Mapping |
| --- | --- |
| Route | `/audit` |
| Current source | `auditEvents` mock |
| Read endpoints | `GET /api/v1/audit/integrity/status`, `GET /api/v1/audit/export`, `GET /api/v1/audit/anchors` |
| Mutation endpoints | `POST /api/v1/audit/integrity/verify`, `POST /api/v1/audit/export`, `POST /api/v1/audit/anchor` |
| Idempotency | Required for verify/export/anchor mutations. |
| RBAC | `audit:read`. |
| Dangerous confirmations | Create anchor, export audit evidence. |
| Loading/error/empty | Legacy unverifiable audit chain, verification failed, no anchors. |
| Gaps | The current table expects searchable event rows. OpenAPI does not list a paginated `GET /api/v1/audit/events`; either add one later or change first integration to integrity/export/anchor UI. |

## Settings

| Item | Mapping |
| --- | --- |
| Routes | `/settings`, `/settings/notices` |
| Current source | Static product/site/branding, local notices |
| Read endpoints | `GET /api/v1/version`, `GET /api/v1/ops/status`, `GET /api/v1/ops/diagnostics`, artifact/license docs from release bundle if served |
| Mutation endpoints | None clearly exposed for product branding/global settings in OpenAPI. |
| Idempotency | Required only if future settings write endpoints are added. |
| RBAC | `settings:read`; `settings:write` for future edits. |
| Dangerous confirmations | None for read-only RC; future config changes need confirmation. |
| Loading/error/empty | Version unavailable, diagnostics redacted. |
| Gaps | Decide whether settings is read-only for RC or backend needs explicit settings APIs. |

## DNSSEC

| Item | Mapping |
| --- | --- |
| Current UI | Static text in Zone Detail; no dedicated route |
| Read endpoints | `GET /api/v1/zones/{id}/dnssec`, `GET /api/v1/zones/{id}/dnssec/trust-anchor` |
| Mutation endpoints | `POST /api/v1/zones/{id}/dnssec/plan`, `/enable`, `/disable`, `/validate` |
| Fixture coverage | `dnssec-status.json` |
| Idempotency | Required for plan/enable/disable/validate. |
| RBAC | Plan/status `dns:plan`; enable/disable `dns:apply`; trust anchor `dns:export`. |
| Dangerous confirmations | Enable/disable DNSSEC, rollover/validate when implemented. |
| Gaps | Add zone-level DNSSEC tab/panel with disabled-by-default status and honest unsupported state. |

## Secure DNS

| Item | Mapping |
| --- | --- |
| Current UI | `/resolver` “Coming soon” cards |
| Read endpoints | `GET /api/v1/secure-dns/status`, `/secure-dns/policies`, `/secure-dns/listeners` |
| Mutation endpoints | `POST /api/v1/secure-dns/policies`, `POST /api/v1/secure-dns/listeners`, `POST /api/v1/secure-dns/listeners/{id}/validate` |
| Fixture coverage | `secure-dns-status.json` |
| Idempotency | Required for create/validate. |
| RBAC | Read/status `dns:plan`; create `dns:apply`. |
| Dangerous confirmations | Create listener, validate listener if it affects generated config, certificate/key actions. |
| Gaps | Add listener policy table and status panel; keep DoQ as supported/unsupported from backend, not static copy. |

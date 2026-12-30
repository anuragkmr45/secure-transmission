---
title: HexDNS Sprint 01 record publication semantics contract and Dev evidence
status: bounded-dev-accepted
scope: HDNS-T0384 contract and HDNS-T0380 Dev closure
owner_role: Tech Lead
last_reviewed_sha: d751ac494cc5eec52cefa591318352cb6be8cf2d
last_reviewed_date: 2026-07-15
supersedes: []
related_requirements: [BRD-BIZ-002, FRD-DNS-004, FRD-DNS-005, FRD-DNS-006, PRD-FUNC-007, TRD-API-003]
related_adrs: [ADR-0020, ADR-0022, ADR-0025]
---

# Sprint 01 record publication semantics contract

## Decision

Manager persistence is not DNS publication. The current scalar record CRUD routes store or disable Manager PostgreSQL record state and append audit in the store transaction. A successful CRUD response proves no change request, approval, provider call, PowerDNS change, DNS response, propagation, independent observation or serving-state activation.

Direct apply is a separate compatibility path. `POST /api/v1/dns/apply` requires authoritative `dns:apply`, an idempotency key and `HEXDNS_ALLOW_DIRECT_DNS_APPLY=true`; it reads Manager state and may call the configured provider. The Manager binary and Compose interpolation fallback disable it, while the maintained base lab and on-prem `.env.example` explicitly enable it for bootstrap/compatibility use. Its provider return and Manager audit are not atomic and do not establish target serving-state Active.

Target governed publication is a third path: draft intent, policy approval, immutable desired generation, fenced Agent delivery, provider read-back and independent DNS verification. That target is not implemented by record CRUD or by relabelling current direct apply.

## Current executable boundaries

| Operation | Authority and state effect | What it does not prove |
|---|---|---|
| `POST /api/v1/zones/{id}/records` | `records:write`; validates one scalar value; commits Manager record plus audit | workflow creation, approval, provider mutation, publication or Active serving state |
| `PATCH /api/v1/records/{id}` | `records:write`; updates Manager record plus audit | provider mutation, propagation or observed convergence |
| `DELETE /api/v1/records/{id}` | `records:write`; marks the Manager record disabled plus audit | provider deletion, workflow submission or DNS withdrawal |
| `POST /api/v1/dns/apply` | separate `dns:apply` compatibility command behind the direct-apply flag | governed Agent-only writing or independently verified Active state |
| `POST /api/v1/change-requests/{id}/execute` | separate approved/due workflow execution command behind its execution guards | durable Agent delivery, production fencing or independent observation |

The stored Manager record status value `active` means administratively enabled in the current compatibility model. It is not the target deployment state `Active`, which requires primary read-back, required-secondary evidence and resolver-path verification.

## Frozen contradiction and accepted bounded implementation

At the immutable product baseline, the API-mode record drawer always invoked CRUD, regardless of its browser-only risk score, but could display `Record applied`, `Propagated to authoritative servers.` or `Submitted for approval`. It also collected reason and ticket without sending them. The accepted T0380 implementation replaces those outcomes with exact Manager-created/updated/disabled language, states that publication/withdrawal is a separate authorized action, labels risk as a non-authoritative browser estimate, removes the unsent controls and gives edit/disable icon controls explicit accessible names. The separate publish button and its `/dns/apply` call remain distinct.

A new intercepted API-mode browser test was baked before the production edit and failed exactly on the old approval-queue drawer. After the correction it passes create, edit and disable with exact bodies, BFF/idempotency behavior, Manager-only outcomes and zero workflow/provider-mutation calls. Commit `d751ac4` extends the focused matrix to seven cases: malformed create (`400`), forbidden disable (`403`), conflicting edit (`409`) and create timeout are sanitized, non-retrying, leave the existing record state unchanged and make no workflow/provider side-effect call. The committed-source run `t0395-d751ac49-46973` passes all 141/141 exact same-daemon Docker browser contracts with zero skipped, flaky or unexpected results, plus client/SSR build, lint, scans, version parity and exact project cleanup. T0380 is therefore Done at bounded Dev scope and T0381 is Ready for independent QA. Stable regression promotion, live PostgreSQL/provider publication and role UAT remain pending.

## Security and recovery boundary

Frontend permissions and risk scoring are convenience controls. Manager route RBAC is authoritative: CRUD uses `records:write`, while direct apply and workflow execution use `dns:apply` plus their respective flags/state guards. The added cases prove browser presentation and retry boundaries through intercepted Manager responses; they do not independently exercise Manager RBAC or PostgreSQL. This task changes no database, provider, Agent or serving state. Reverting the tests cannot recover DNS; a later code rollback must preserve fail-closed Manager-only wording rather than restore false publication or approval claims.

## Review outcome

Separate code/config review traced CRUD from route RBAC through handlers into Seed/PostgreSQL store transactions and traced provider mutation only through the distinct direct-apply/workflow paths. Product/QA review verified that OpenAPI, lifecycle, as-built architecture, PRD/FRD/TRD, RTM and limitations distinguish the immutable-baseline contradiction from the bounded T0380 implementation. Security/recovery review verified that frontend risk/permission checks are not represented as authoritative and that the test change mutates no persisted or serving state.

The focused test was added before the production correction and failed on the old unsupported approval/publication presentation. The seven-case final matrix passes on committed source, and the complete 141-case aggregate passes. Retained evidence `.hexdns-airgap-work/frontend-quality-evidence/t0395-d751ac49-46973.json` has SHA-256 `fbc2fd1f7ff8bf454ca59b022b8c9875814233f76b80107901c52ef91ba88dfd`; source fingerprint is `a3ec2eab5b80c6b2998d4611d7e9ae089570770a5cec1ddfc8abe178047688a9`; quality image is `sha256:8325317a3688266c658720a431675f26f4fd1c8e82a07f5fe68549b417a42784`. This accepts T0380 Dev evidence only, not T0381 independent QA or DNS publication.

## Evidence

- `hexdns-console/src/routes/_app.zones.$id.tsx:700-898`
- `hexdns-console/e2e/specs/record-publication-truth.spec.ts:179-421`
- `services/manager-api/internal/api/server.go:471-474`
- `services/manager-api/internal/api/server.go:764-853`
- `services/manager-api/internal/api/server.go:2079-2192`
- `services/manager-api/internal/store/postgres.go:770-921`
- `services/manager-api/openapi/openapi.yaml:757-823`
- `services/manager-api/openapi/openapi.yaml:1038-1070`
- `services/manager-api/internal/config/config.go:135-149`
- `deploy/onprem/.env.example:52-61`
- `deploy/onprem/docker-compose.vm1-management.yml:30-42`
- `deploy/lab/docker-compose.yml`

Classification: `VERIFIED_CODE`, `VERIFIED_CONFIG`, `VERIFIED_SCHEMA`, `VERIFIED_TEST`, `VERIFIED_RUNTIME`, `CONTRADICTED`.

No independent QA, live PostgreSQL record-CRUD qualification, stable regression promotion, provider publication, UAT, production, release or GA pass is claimed. Product, release and GA remain **NO-GO / UNVERIFIED**.

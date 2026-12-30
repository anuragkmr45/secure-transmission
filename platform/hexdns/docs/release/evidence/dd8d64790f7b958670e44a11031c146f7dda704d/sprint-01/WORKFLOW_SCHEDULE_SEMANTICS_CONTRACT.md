---
title: HexDNS Sprint 01 scheduling and manual-run contract
status: bounded-documentation-contract-accepted
scope: HDNS-T0374 at source baseline dd8d64790f7b958670e44a11031c146f7dda704d
owner_role: Technical Writer
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-14
supersedes: []
related_requirements: [FRD-WF-006, GA-CONTRACT-001, NFR-MAINT-002, NFR-OPS-001, PRD-FUNC-010, PRD-FUNC-011, TRD-API-004]
related_adrs: [ADR-0023, ADR-0028]
---

# Sprint 01 scheduling and manual-run contract

> Historical checkpoint: this document records the T0374 manual-run contract. B0015/commit `098ce27` later added durable PostgreSQL jobs and a separately gated Manager worker. See `DURABLE_WORKFLOW_SCHEDULER_IMPLEMENTATION.md`; the historical evidence and hashes below are not rewritten as if that worker existed at this checkpoint.

## Decision

Scheduling is a control-plane metadata command. `POST /api/v1/change-requests/{id}/schedule` accepts an object whose required public field is the future RFC3339 value `scheduledFor`, requires `dns:apply` plus an `Idempotency-Key` header, and moves only an eligible Approved request into Scheduled state. The transaction also updates timestamps and appends audit/workflow history; “metadata” means that it does not execute the request, call a DNS provider, or prove DNS publication.

The current implementation has no background scheduler. Time passing does not execute a scheduled request. An authorized operator can explicitly scan and dispatch due requests with `POST /api/v1/change-requests/run-due` while the scheduler feature flag is enabled, or invoke a single due Scheduled request through `POST /api/v1/change-requests/{id}/execute`; direct execution rejects a Scheduled request whose timestamp is still in the future. The OpenAPI operations define no JSON request body for either command, but the current Manager ignores supplied body bytes rather than rejecting them. Dispatched execution separately requires `dns:apply`, an `Idempotency-Key` header and the workflow-execution feature flag; current quorum and stale-diff enforcement have the bounded gaps described below.

At its original T0374 checkpoint, this document does not claim the console already conforms or enable scheduling/execution. B0001/T0369 now provide bounded console parity and T0373 provides bounded fresh-project Manager/PostgreSQL operational evidence through the process-local mock provider. Those later passes do not close T0370-T0372, T0378, B0015, provider cutover, DNS publication, production, release, or GA.

## Verified Manager and OpenAPI boundary

| Command | Input and guard | Current bounded effect | Explicitly absent |
|---|---|---|---|
| Schedule | required future `scheduledFor`; no additional public properties; `dns:apply`; idempotency header; Approved state | stores `scheduled_for` and Scheduled state, updates timestamps, and appends audit/workflow history | provider call, execution, automatic wake-up |
| Unschedule | no OpenAPI JSON body; `dns:apply`; idempotency header; Scheduled state | restores Approved state, clears `scheduled_for`, and appends audit/workflow history | provider call or execution |
| Run due | no OpenAPI JSON body; `dns:apply`; idempotency header; scheduler flag | after a successful due-list scan, dispatches each request through the execution path and returns outer `200` with per-item success/status results; request-level/auth/config/list failures return non-200 | resident/background scheduler, durable job ownership or automatic retry |
| Execute | no OpenAPI JSON body; `dns:apply`; idempotency header; execution flag; Approved or due Scheduled state | current lab/dev path may invoke the configured provider | implied approval/scheduling, target Agent-only writer, independent publication proof |

Evidence:

- `services/manager-api/internal/api/server.go:479-488`
- `services/manager-api/internal/api/server.go:1121-1289`
- `services/manager-api/internal/config/config.go:145-152`
- `services/manager-api/internal/store/workflow_postgres.go:324-399`
- `services/manager-api/internal/store/store.go:1765-1816`
- `services/manager-api/openapi/openapi.yaml:1147-1283`
- `services/manager-api/openapi/openapi.yaml:3338-3343`

Classification: `VERIFIED_CODE`, `VERIFIED_CONFIG`.

The OpenAPI operation names `scheduledFor`, rejects additional public properties at schema level, and states that scheduling does not execute. It documents the feature-gated `run-due` batch scanner and the separate single-request execute operation; neither is invoked merely because time passes. The standard lab configuration does not enable `HEXDNS_ENABLE_WORKFLOW_SCHEDULER`, so no maintained deployment topology currently demonstrates enabled due-batch execution.

Evidence:

- `services/manager-api/openapi/openapi.yaml:1147-1155`
- `services/manager-api/openapi/openapi.yaml:1249-1290`
- `deploy/lab/docker-compose.yml:313-321`
- `scripts/quality/tests/test_validators.py:318-411`

Classification: `VERIFIED_CONFIG`, `VERIFIED_TEST`.

This is a public-contract/static-regression classification, not complete runtime hardening. The generic schedule decoder rejects unknown fields in the first decoded object but has no request-size limit and does not reject duplicate keys or trailing JSON values. Schedule, unschedule and outer `run-due` have no durable idempotency reservation, canonical request hash, duplicate suppression or retained response replay. PostgreSQL execute inserts a unique idempotency key when execution starts, but pre-start failures are not reserved and no response is replayed. Unschedule, `run-due` and execute ignore supplied body bytes despite having no OpenAPI request body. Execution checks quorum only when an approval summary is present, and stale-diff blocking only when `HEXDNS_BLOCK_STALE_DIFF_EXECUTION=true`. T0374 records these boundaries; it does not convert them into passes.

Evidence:

- `services/manager-api/internal/api/server.go:1121-1212`
- `services/manager-api/internal/api/server.go:1220-1265`
- `services/manager-api/internal/api/server.go:2921-2928`
- `services/manager-api/internal/api/server.go:2968-2974`
- `services/manager-api/internal/store/workflow_postgres.go:472-500`
- `services/manager-api/migrations/003_change_workflow.sql:132-145`
- `docs/release/KNOWN_LIMITATIONS.md`

Classification: `PARTIAL`, `VERIFIED_CODE`, `CONTRADICTED`.

## Preserved executable contradictions

At this contract checkpoint the workflow page is not conformant. It exposes Schedule for Pending requests even though Manager requires Approved state, sends `scheduled_for` instead of `scheduledFor`, displays a fixed 14:30 UTC maintenance window while transmitting a different generated time, and implies execution will proceed after quorum even though no background scheduler exists. Its Execute dialog sends an undocumented JSON body and claims window bypass, a pre-apply snapshot, DC1/DC2 application, and asynchronous execution without source-backed guarantees.

Evidence:

- `hexdns-console/src/routes/_app.workflows.tsx:429-452`
- `hexdns-console/src/routes/_app.workflows.tsx:682-775`
- `docs/release/KNOWN_LIMITATIONS.md`

Classification: `CONTRADICTED`, `VERIFIED_CODE`.

T0369 corrected the exact client field, eligible state, confirmation and outcome copy, and omitted the execute body. T0373 passed the reproducible Docker-first operational gate for fresh PostgreSQL persistence, restart survival and explicit mock-provider dispatch. T0370-T0372 and T0378 still own independent endpoint QA, stable regression, and real-role UAT. B0015 remains open for a durable scheduler with claim expiry, retry, ordering and restart recovery; truthful manual-run behavior is not that scheduler. Strict runtime request-body enforcement and complete retained idempotency remain open hardening work rather than hidden T0374/T0373 passes.

## Compatibility, recovery and acceptance boundary

This documentation checkpoint changes no runtime behavior or endpoint compatibility. OpenAPI is tightened with `additionalProperties: false` to match the existing Manager rejection of unknown schedule fields, while the remaining decoder gaps stay disclosed. The later console correction removes a client-only invalid spelling and unsupported claims. It must not auto-run existing schedules, change feature-flag defaults, add a provider call, or mutate an activated DNS generation.

Reverting this documentation would restore an ambiguous public contract and must fail the focused static regression. Reverting the later console correction would restore B0001/T0369 and must fail the focused browser regression; no DNS rollback applies because the correction itself changes no serving state.

Product, release and GA remain **NO-GO / UNVERIFIED**.

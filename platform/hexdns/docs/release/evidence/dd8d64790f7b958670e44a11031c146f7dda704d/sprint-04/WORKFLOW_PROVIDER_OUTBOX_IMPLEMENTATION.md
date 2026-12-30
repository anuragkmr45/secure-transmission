---
title: HexDNS Sprint 04 workflow provider outbox implementation
status: bounded-candidate
scope: HDNS-B0011 partial correction at source baseline dd8d64790f7b958670e44a11031c146f7dda704d
owner_role: Tech Lead
last_reviewed_sha: 14460d4b9f58e08d3148df2ae98f6a0ff286bed7
last_reviewed_date: 2026-07-15
supersedes: []
related_requirements: [BRD-MAT-004, PRD-MAT-004, FRD-MAT-004, NFR-MAT-004, TRD-MAT-004, GA-MAT-004]
related_adrs: [ADR-0023, ADR-0025, ADR-0026]
---

# Sprint 04 Workflow Provider Outbox Implementation

## Outcome

The governed workflow execution path now commits its execution ledger, immutable provider-dispatch payload, Manager desired-state projection, `Executing` request transition, audit event, and workflow event in one PostgreSQL transaction before attempting a provider mutation. The provider call remains synchronous in the Manager process, but a crash before the call no longer loses the approved dispatch intent.

The outbox records `pending`, `dispatching`, `succeeded`, `failed`, or `ambiguous`. Known pre-application failures are recorded as failed. A PowerDNS mutation transport failure, non-2xx response, or response-decode failure is conservatively treated as outcome-unknown. A provider success followed by Manager finalization failure is also ambiguous. Neither case is blindly replayed.

Migration 025 adds one durable attempt row when a pending outbox transitions to `dispatching`. The row starts as `dispatching` and transitions in the same Manager finalization transaction to `succeeded`, `failed`, or `ambiguous`, retaining its result, sanitized error classification, start time, and finish time. A partial unique index permits only one active attempt for an outbox. Pre-dispatch failure and recovery do not invent an attempt; stale in-flight recovery terminates the existing attempt as ambiguous.

On Manager startup, stale `pending` rows are failed with `PROVIDER_DISPATCH_NOT_STARTED`; stale `dispatching` rows become `ambiguous` with `PROVIDER_OUTCOME_REQUIRES_RECONCILIATION`. Recovery updates the request, execution ledger, outbox, audit, and workflow event atomically without invoking the provider. The configurable recovery age defaults to 60 seconds, is bounded to 10 seconds through one hour, and must exceed the configured PowerDNS HTTP timeout by more than five seconds.

## Transaction boundary

`RecordExecutionStart` first locks and compare-and-sets the eligible request, then inserts the execution ledger and outbox, applies the planned Manager desired-state mutations, appends audit/workflow events, and commits. Only after this returns does the handler mark the outbox `dispatching` and call the DNS provider.

Terminal success, known failure, and ambiguous outcome each have explicit store operations. The desired-state payload is not rewritten during finalization. This makes the pre-provider intent durable, but it does not make PostgreSQL and PowerDNS one transaction.

## Expected-red and review corrections

- The first focused test run failed to compile because the outcome-unknown error type and classification API did not exist.
- Review corrected execution-start ordering so the request compare-and-set lock is acquired before desired-state writes. Concurrent execution cannot leave duplicate desired-state mutations.
- The first extended PostgreSQL QA run reached the new recovery phase but failed because its JSON assertion omitted parentheses and PostgreSQL parsed `text ->> unknown`. Commit `736906a` retained the underlying `psql` diagnostic; commit `10514a1` corrected both assertions. This was a QA expression defect, not a runtime recovery failure.
- The attempt-ledger regression was added before its implementation and failed to compile because `ListWorkflowExecutionAttempts` and the terminal attempt statuses did not exist. Commit `14460d4` adds the Seed/PostgreSQL implementation, migration 025, and success/failure/ambiguity/recovery assertions.

## Current verification

Exact committed source `14460d4b9f58e08d3148df2ae98f6a0ff286bed7` passed `make lab-workflow-schedule-qa` as run `t0370-14460d4b-1784141827-4776`:

- 61/61 scenarios and 25/25 fresh migrations;
- strict input, authentication, RBAC, idempotency, timeout, PostgreSQL-loss, schedule/unschedule CAS, execution-start CAS, migration backfill, scheduler lease, and restart checks;
- every asserted successful provider dispatch retained exactly one finished `succeeded` attempt;
- one stale `pending` outbox classified failed without dispatch;
- the stale `pending` recovery retained zero attempts, while one stale `dispatching` attempt became finished `ambiguous` without replay;
- generated credential/body sentinels absent from Manager logs;
- unchanged source fingerprint `f8fdedec1c65ac9e2d236f98fe0d63fa475879134a836893ed8281a791c2e464`;
- zero retained project containers, volumes, or networks.

The retained mode-`0600` JSON is `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-14460d4b-1784141827-4776.json`, SHA-256 `7eae8736b9378ed0f88a1e3b521738601686197748ee5ea4da653a695c41b29b`. It binds Manager image `sha256:9db6f8ff78697d587b9dc9f02a6afd544f97bef08ae10e6ac4e5320b2c772264`, PostgreSQL image `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`, and QA client image `sha256:44b096faa69c0c317fb68e9df82da930aaee69653f1c2316c61ec4b7f8970fac`.

The same exact source passed the complete frontend quality aggregate as run `t0395-14460d4b-8905`: client and SSR builds, lint across 181 files with zero errors and 16 warnings, artifact/secret scans, and 142/142 browser contracts with zero skipped, flaky, or unexpected results. It includes the BFF bearer-free browser and Keycloak session-cookie security contracts. Retained JSON SHA-256 is `798fb85409373b858b2ed73fa46b1089c72ae0a8c32e9c2439ce75216beb9131`; cleanup found zero project resources.

Focused atomicity and ambiguity tests, the complete Manager test suite, Manager vet, formatting, 120/120 validator tests, and 11/11 Compose renders also passed. The Compose validator retains 362 known strict-hardening findings.

## Security and recovery boundary

- Existing execution authorization, approval/quorum, validation, stale-diff, idempotency, audit, and redaction checks remain ahead of dispatch.
- Outbox payload and errors remain in Manager PostgreSQL; provider errors are not reflected raw to the browser.
- Attempt rows provide durable operational evidence but are mutable from their initial `dispatching` status to one terminal status; they are not the cryptographic audit chain and do not authorize replay.
- Unknown mutating outcomes fail closed and require reconciliation. A GET/read failure is not misclassified as a potentially applied mutation.
- Startup recovery is bounded and does not replay the provider call.
- The process-local mock provider proves Manager/PostgreSQL state transitions only. It exposes no DNS listener and provides no authoritative-client answer.

## Remaining work and status

`HDNS-B0011` remains **In Progress**. This candidate is a bounded Manager-direct safety improvement, not full ADR-0023 delivery. The following remain open:

- asynchronous leased outbox dispatch and durable Agent inbox/deduplication;
- zone generation, desired/observed hashes, epochs, writer fencing, and stale-generation rejection;
- independent PowerDNS read-back, authoritative DNS query, secondary/resolver quorum, and drift classification;
- newer verified generation forward recovery for ambiguous or failed application;
- common delivery for direct apply, ACME DNS-01, rollback, and other competing mutation paths;
- HA worker ownership, poison-task operations, production monitoring, retention, backup, and qualification.

Product, release, RC, and GA remain **NO-GO / UNVERIFIED**. T0398 remains separately deferred/Blocked pending an initially empty ARM64 target.

## Evidence

- `services/manager-api/internal/api/server.go:1274-1458`
- `services/manager-api/internal/api/workflow_recovery.go:14-38`
- `services/manager-api/internal/api/workflow_execution_atomicity_test.go:50-335`
- `services/manager-api/internal/store/workflow_postgres.go:524-1151`
- `services/manager-api/internal/store/store.go:425-448, 2330-2640`
- `services/manager-api/internal/dns/dns.go:12-35`
- `services/manager-api/internal/dns/powerdns.go:86-190`
- `services/manager-api/migrations/024_workflow_execution_outbox.sql:1-30`
- `services/manager-api/migrations/025_workflow_execution_attempts.sql:1-34`
- `scripts/dev/lab-workflow-schedule-qa.sh:1366-1449`

Classification: `PARTIAL`, `VERIFIED_CODE`, `VERIFIED_TEST`, `VERIFIED_LAB`, `UNVERIFIED_DNS_PUBLICATION`, `PRODUCTION_GAP`.

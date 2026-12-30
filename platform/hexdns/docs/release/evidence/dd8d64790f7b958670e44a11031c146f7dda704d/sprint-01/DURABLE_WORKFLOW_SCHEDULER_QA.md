---
title: HexDNS durable workflow scheduler independent QA evidence
status: bounded-current-source-qa-accepted
scope: HDNS-T0370 at source commit 914a90afcbeaca3b88c4c514964392af0cefabbb
owner_role: QA Lead
last_reviewed_sha: 914a90afcbeaca3b88c4c514964392af0cefabbb
last_reviewed_date: 2026-07-15
supersedes: [DURABLE_WORKFLOW_SCHEDULER_IMPLEMENTATION independent-QA pending marker]
related_requirements: [FRD-WF-006, GA-CONTRACT-001, NFR-MAINT-002, NFR-OPS-001, PRD-FUNC-010, PRD-FUNC-011, TRD-API-004]
related_adrs: [ADR-0023, ADR-0028]
---

# Durable workflow scheduler independent QA

## Acceptance and boundary

HDNS-T0370 is accepted at bounded independent endpoint-QA scope. A hardened non-root client exercised schedule, unschedule, direct execute, compatibility `run-due`, and automatic durable-worker behavior through public Manager HTTP against a fresh 23-migration PostgreSQL database. Both disabled and enabled scheduler phases ran, followed by a worker-enabled restart phase.

The configured provider was process-local mock. Its projection count proves that the guarded execution path invoked that provider once where expected; it is not a PowerDNS, Agent, dnsdist, Unbound or DNS-client result. The task does not establish retained idempotent HTTP response replay, a claim heartbeat, automatic reconciliation of ambiguous post-start execution, production alerting, release, RC or GA. Product and GA remain **NO-GO / UNVERIFIED**.

## Fresh PostgreSQL QA matrix

Command: `make lab-workflow-schedule-qa`

```text
Run                         t0370-914a90af-1784130947-12281
Repository HEAD             914a90afcbeaca3b88c4c514964392af0cefabbb
Source fingerprint          ca2879f269a49054039393d507cbed2e743f81abfda64debe05e39c785d1fa79
Migrations                   23/23
Scenarios                    59/59 passed
Manager image               sha256:bf02e703cab6d4a249c4e98884cec75ff8b525df2a87fe2aec59f2b33100f701
PostgreSQL image            sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777
QA client image             sha256:0cb15ffaa85732aa3f1da6835d7d3d95d78ebb91cb471583b7508e79ee2614d3
Evidence SHA-256            9a0fce73fd0944e766f109c41b808c614961f15bda785b7ac14f9ffc28ae4fcb
Cleanup                     0 containers, 0 volumes, 0 networks
```

The accepted matrix contains:

| Boundary | Accepted evidence |
|---|---|
| Positive schedule/unschedule/direct execute and due compatibility dispatch | 8 endpoint mutations and denials plus 10 strict due-query cases |
| Strict decoding | 5 malformed schedule bodies and 3 bodyless-endpoint byte negatives |
| Authentication, RBAC and idempotency precedence | 16 cases across all four mutations |
| Truthful state conflicts and concurrency | 2 state conflicts, one-winner schedule/unschedule CAS, one-winner execution-start CAS and global execution-key collision without replay |
| Timeout and dependency loss | Authenticated row-lock timeout, in-flight PostgreSQL stop, redacted failure, restart and exact non-mutation recovery |
| Upgrade/restart | Migration 022 backfill of a scheduled request and three healthy Manager/client phases |
| Worker behavior | Disabled scheduler denial; enabled manual `run-due`; automatic completion without `run-due`; unexpired-claim preservation; expired-claim recovery and completion on attempt 2 |
| Audit and secrecy | System claim/completion events, denied scheduler event, Manager log generated-credential/body-sentinel scan, unchanged source and exact cleanup |

The sanitized retained record is `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-914a90af-1784130947-12281.json`, mode `0600`. It is local QA evidence rather than a signed release artifact.

## Browser and cross-layer impact review

The exact Docker aggregate `t0395-914a90af-8200` passed 142/142 contracts with zero skipped, flaky or unexpected outcomes. Its workflow-schedule cases cover future scheduling, due-state transition, bodyless execution, slow-response locks, invalid local time, failed/stale state reconciliation, definitive and ambiguous failures, request-ID suppression, permission narrowing and bearer-free browser traffic.

The complete fixed-source `make ci` run passed Manager/Agent suites, API fixtures, direct DNS and governed workflow smokes, signed Agent reconciliation, service health, HA, redaction, hardening, audit, compliance, identity, secrets and exact project cleanup. Those broader paths demonstrate non-regression, but their DNS answers do not prove the scheduler's mock-provider cases published to live DNS.

## Security and recovery review

- Public mutations require authentication, the correct RBAC permission and a valid idempotency key before body/state processing.
- PostgreSQL claims are token-bound; selection is ordered, uses row locking and prevents a peer from recovering an unexpired claim.
- Execution-start compare-and-set and the globally unique execution key guard provider invocation. An ambiguous post-start crash dead-letters for reconciliation rather than replaying blindly.
- Pre-execution retry is bounded; missing claim heartbeat and operational dead-letter reconciliation remain production gaps.
- Database restart, migration backfill, lease expiry and exact cleanup pass. Activated external DNS recovery was not exercised because the QA provider was process-local mock.

## Disposition

- HDNS-T0370 is Done at bounded independent QA scope.
- HDNS-T0371 becomes Ready for stable Docker-first promotion of the same durable-worker matrix.
- T0372/T0378 broader real-role UAT, T0446 retained response replay and live DNS publication remain open.
- T0398 remains deferred/Blocked pending an initially empty ARM64 target.

## Evidence

- `scripts/dev/lab-workflow-schedule-qa.sh`
- `services/manager-api/migrations/022_durable_workflow_scheduler.sql`
- `services/manager-api/internal/api/workflow_scheduler.go`
- `services/manager-api/internal/api/workflow_scheduler_test.go`
- `services/manager-api/internal/api/workflow_schedule_security_test.go`
- `services/manager-api/internal/store/workflow_scheduler_postgres.go`
- `hexdns-console/e2e/specs/workflow-schedule-contract.spec.ts`
- `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-01/DURABLE_WORKFLOW_SCHEDULER_IMPLEMENTATION.md`

Classification: `VERIFIED_CODE`, `VERIFIED_CONFIG`, `VERIFIED_MIGRATION`, `VERIFIED_TEST`, `VERIFIED_RUNTIME`, `BOUNDED_QA`.

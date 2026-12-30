---
title: HexDNS durable workflow scheduler implementation evidence
status: bounded-current-source-acceptance
scope: HDNS-B0015 bounded scheduler implementation and current-source acceptance
owner_role: Tech Lead
last_reviewed_sha: 52f544b481f7ef5d67b7efaa45b894832f64bb81
last_reviewed_date: 2026-07-18
supersedes: [T0374 manual-only dispatch assumption]
related_requirements: [FRD-WF-006, FRD-WF-007, NFR-REL-001, PRD-FUNC-011, TRD-API-004]
related_adrs: [ADR-0023, ADR-0028]
---

# Durable workflow scheduler implementation evidence

## Implemented boundary

Scheduling still performs no inline DNS-provider mutation. The same PostgreSQL transaction that changes an Approved request to Scheduled now creates or resets one `workflow_schedule_jobs` row. Migration 022 backfills already-Scheduled requests so an upgrade does not silently lose due work. Unschedule and cancel move a live job to Cancelled in their request transaction.

The disabled-by-default Manager worker requires all three controls: workflow DNS execution, workflow scheduling, and `HEXDNS_ENABLE_WORKFLOW_SCHEDULER_WORKER`. It recovers eligible state, claims due jobs with `FOR UPDATE ... SKIP LOCKED`, a random claim token and an expiry, then calls the existing execution-start path with the job's stable execution key. Candidate selection is ordered by schedule/create/ID and blocks a later job for the same zone while earlier work is queued, retrying or claimed.

Only a Scheduled request with the same saved instant can be retried after an expired claim. An unexpired claim is not recovered by a peer worker. A request that has already entered Executing but loses its claim is treated as ambiguous and dead-lettered for reconciliation rather than blindly replayed. Pre-execution timeout/429/5xx failures may retry up to five attempts with bounded exponential jitter; the final delay cannot exceed five minutes. `run-due` remains a separately authorized compatibility scanner.

Evidence:

- `services/manager-api/migrations/022_durable_workflow_scheduler.sql`
- `services/manager-api/internal/store/workflow_postgres.go`: atomic schedule/unschedule/cancel job mutation
- `services/manager-api/internal/store/workflow_scheduler_postgres.go`: recovery, claim and finish transactions
- `services/manager-api/internal/api/workflow_scheduler.go`: worker loop, guarded execution and backoff
- `services/manager-api/cmd/hexdns-manager/main.go`: process lifecycle and graceful cancellation
- `services/manager-api/internal/config/config.go`: fail-closed flags and bounded tuning
- `deploy/onprem/docker-compose.vm1-management.yml`: disabled-by-default on-prem controls

Classification: `VERIFIED_CODE`, `VERIFIED_CONFIG`, `VERIFIED_MIGRATION`.

## Security and failure behavior

The worker uses the internal system actor and emits claim, recovery and terminal audit/workflow events without introducing a public scheduler credential or bypassing the existing execution status/time/due compare-and-set. Claim completion requires the exact job, change request and claim token. Global execution-key reservation remains the final provider-call guard. Errors retained in jobs/audit are bounded and sanitized. Generated credentials and request-body sentinels did not appear in Manager logs during the isolated run.

This design is at-least-once dispatch with fail-closed execution-start reconciliation. It does not claim an atomic transaction across PostgreSQL and an external DNS provider, complete retained HTTP-response replay, or mathematical exactly-once provider delivery.

Evidence:

- `services/manager-api/internal/api/workflow_scheduler_test.go`
- `services/manager-api/internal/api/workflow_schedule_security_test.go`
- `services/manager-api/internal/store/workflow_scheduler_postgres.go`
- `scripts/dev/lab-workflow-schedule-qa.sh`

Classification: `VERIFIED_TEST`, `VERIFIED_LAB`, `PARTIAL`.

## Executed evidence

Implementation commit: `098ce2793edbde9417404684005b2bdb764d6273` (`feat(manager): add durable workflow scheduler`).

The source-identical pre-commit isolated run used:

| Field | Result |
|---|---|
| Command | `make lab-workflow-schedule-qa` |
| Run | `t0370-3fbb0a58-1784112356-96846` |
| Source fingerprint | `07fee93b857eef7e22f3e1a1585ce481d221a664ef98b3c63c3fc2ada45e7a4e` |
| Manager image | `sha256:141e27c37ba716b3d1a6eecfcb16f2270275d3465d8fb7a85360a84f7ec4b3a6` |
| PostgreSQL image | `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777` |
| QA client image | `sha256:bca008b6c6cbe0860242b32ed60de371decc4d16a85fbad47d7c76755057123e` |
| Database | fresh PostgreSQL; 22/22 migrations |
| Scenarios | 59 passed; zero reported failures |
| Durable cases | upgrade backfill, automatic execution without `run-due`, valid-claim preservation, expired-claim recovery on attempt 2, one provider projection and claim/recovery/completion audit checks |
| Failure cases | strict input/auth/RBAC/idempotency precedence, row-lock cancellation, database loss/recovery, schedule and execution CAS, global-key collision, redacted errors/log scan |
| Retained JSON | `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-3fbb0a58-1784112356-96846.json`; SHA-256 `f191b50fd23a2b2b07668dc90945ee3b4eb326795f6affb8617985e59ca5eb64` |
| Cleanup | zero project containers, volumes and networks |

The complete Manager suite, Manager build, Manager/Agent vet, formatting check and focused migration/scheduler tests also passed before the implementation commit. OpenAPI fixed-route parity remained 179/179 and all 11 checked Compose profiles rendered.

## Current-source scheduler refresh

After the repository's migration boundary reached 041 and the BFF fixture
changed, the scheduler QA wrapper correctly rejected an older local fixture
without a current approval record. Rebuilding with `make frontend-quality-image`
and rerunning the same target on 2026-07-18 produced the following current
source result:

| Field | Result |
|---|---|
| Run | `t0370-8a67e4c3-1784382591-14994` |
| Source fingerprint | `bae5c99f17d952525f3ecc234a00300c2ead992b627deeb54af29bc35521dcde` |
| Manager image | `sha256:f31a678ea20ecb3d32db350f6234989df7b4bbb41cc1e38404a593429b9f8eff` |
| PostgreSQL image | `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777` |
| QA client image | `sha256:ba31780258c2d360e9f9f42ac77f01af72bf31391f596451e4db62163be7a105` |
| Scenarios | `61/61`, 41 migrations, zero skipped or weakened checks |
| Coverage | strict body and precedence, CAS races, timeout/loss recovery, automatic scheduler, lease expiry, startup outbox recovery and redaction |
| Retained evidence | `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-8a67e4c3-1784382591-14994.json`; SHA-256 `9d223a0bddf58c3232e8c1e5341e57a488e46040f58473359d7a43de84e3ab46` |
| Cleanup | zero project containers, volumes and networks |

This earlier refresh is retained as historical current-source evidence from its
run. The independent QA and real-role UAT refresh below supersedes its pending
markers for the bounded scheduler acceptance, while provider/DNS publication,
Agent-only writer fencing, production failover and clean-target ARM64
qualification remain outside that acceptance.

## Current-source independent QA and real-role UAT refresh

At committed source `52f544b481f7ef5d67b7efaa45b894832f64bb81`, the supported
fresh-project acceptance commands passed without source mutation:

| Gate | Result |
|---|---|
| `make frontend-quality-image` | Approved PostgreSQL fixture and current Manager/quality images; Manager `sha256:8a3091c8b48584beb32c400dff7066e0d0fa5adafc3bc8cd88946c95a75d684f`; quality `sha256:63534bdb265176ce67e629d75887a17a28295ce2e8441eaf89f48df6e2f032be` |
| `make lab-workflow-schedule-qa` | Run `t0370-52f544b4-1784390844-84963`; 61/61 scenarios across 41 migrations; source fingerprint `91fb25052cc307c946d30a722667b499dc09c2f8b3f95bb9301f3e4d05b90da2`; retained JSON SHA-256 `2b0269cf6915a55c4f4d389fd9d901695910d91a559dee72bee0836c4a307381`; zero project resources after cleanup |
| `make lab-workflow-scheduler-uat` | Run `t0372-52f544b4-1784390623-84315`; manual browser phase 1/1 and automatic-after-restart phase 1/1 against fresh PostgreSQL and PowerDNS; retained JSON SHA-256 `011607b9e6e089744abd2275cb97374b59b5253af2e1d763b4c57f22eda837e7`; browser bearer/localStorage checks pass; zero project resources after cleanup |

The current QA harness proves strict decoding, authorization/RBAC,
idempotency precedence, row-lock timeout and database-loss recovery, claim
ownership, lease expiry, automatic dispatch, migration backfill, startup
outbox recovery, redaction and no-replay ambiguity handling. The UAT harness
proves truthful schedule/unschedule behavior, bodyless compatibility dispatch,
Manager restart, automatic durable-worker completion and a PowerDNS provider
execution result through the BFF cookie boundary. Both records explicitly avoid
claiming an independently observed DNS client answer.

The final committed frontend regression used `make frontend-quality-image` followed by `make frontend-quality-all`:

| Field | Result |
|---|---|
| Source | `fd40891fe3a413dd661827ccfcfb705d40edc3e5`; fingerprint `9fd93be180c94601826980e825d2c3bc173824f4f6e5bc38509351399a6101d0` |
| Run | `t0395-fd40891f-12348` |
| Images | quality `sha256:0434301f39829f4c8e8ee14f7a9a8bb63fe9ec76c96540770c549dd345f41c87`; Manager `sha256:141e27c37ba716b3d1a6eecfcb16f2270275d3465d8fb7a85360a84f7ec4b3a6`; PostgreSQL `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777` |
| Build/lint | client and SSR pass; 175 linted files, zero errors and 16 existing warning-class findings |
| Browser contract | 136 discovered, expected and executed; 136 passed; zero skipped, flaky or unexpected results |
| Scheduler UI coverage | exact `scheduledFor`, no inline-execution claim, truthful durable-versus-operator dispatch copy, bodyless due execution, uncertain-outcome reconciliation, permission gating and no browser bearer |
| Retained JSON | `.hexdns-airgap-work/frontend-quality-evidence/t0395-fd40891f-12348.json`; mode `0600`; SHA-256 `983f45545c08c103f4b2dc4ef7532953232b71aa54630f815192ee8fa167eb8c` |
| Cleanup | evidence records zero project/runner containers, volumes and networks, unchanged source and removed transient state; independent project cleanup verification passed |

An earlier run at the same reviewed source was rejected because one mock page exceeded the hydration wait and passed only on Playwright retry. The unchanged rerun above passed with zero flaky results, so only the final run is accepted. Before that, the aggregate exposed and rejected a two-line Prettier defect; commit `3bb1c32` corrected it and `fd40891` bound the corrected UI hash into the review manifest.

Acceptance markers:

- `review=accepted`: bounded current-source QA and real-role UAT acceptance is recorded above; production review remains separate.
- `dev=pass`: implementation, migration, unit, build, vet and formatting checks passed.
- `qa=pass`: bounded automated fresh-PostgreSQL QA passed; this is not independent QA.
- `regression=pass`: current-source scheduler QA and the stable lab regression are recorded; the frontend aggregate remains a cross-cutting non-regression gate.
- `security=pass`: bounded fail-closed authorization, claim ownership, ambiguity, redaction and isolated-network cases passed.
- `uat=pass`: distinct real-role browser schedule/unschedule and automatic-worker journey passed; no real DNS-client observation is claimed.
- `recovery=pass`: bounded database restart, migration backfill, lease expiry and ambiguous-start non-replay behavior passed; provider/DNS forward recovery was not exercised.

## Remaining production gaps

- No lease heartbeat extends claims during long provider operations; production claim TTL must exceed the supported operation/skew envelope or add renewal.
- Dead-letter alerting, operator reconciliation UI/runbook and SLOs are not complete.
- The run used the process-local mock provider. It proves no PowerDNS serving response, dnsdist/Unbound behavior, Agent activation, DNSSEC effect or client publication.
- Full retained idempotent response replay remains T0446.
- The Manager remains a possible direct provider writer; Agent-only fencing/outbox/inbox cutover remains open.
- Independent QA, durable-worker cross-layer stable regression, real-role UAT, strict release, clean-target ARM64 T0398 and production/GA acceptance remain open.

`HDNS-B0015` is accepted as **Done at bounded scheduler QA/UAT scope**. Agent-only
writer fencing, provider response replay, production alerting/failover,
independent DNS observation, clean-target ARM64 qualification and product,
release and GA acceptance remain **NO-GO / UNVERIFIED**.

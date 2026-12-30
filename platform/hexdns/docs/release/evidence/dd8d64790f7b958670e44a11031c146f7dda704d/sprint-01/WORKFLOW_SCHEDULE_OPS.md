---
title: HexDNS Sprint 01 workflow scheduling operations evidence
status: bounded-ops-accepted
scope: HDNS-T0373 at source baseline dd8d64790f7b958670e44a11031c146f7dda704d
owner_role: Platform Engineer
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-14
supersedes: []
related_requirements: [FRD-WF-006, GA-CONTRACT-001, NFR-MAINT-002, NFR-OPS-001, PRD-FUNC-010, PRD-FUNC-011, TRD-API-004]
related_adrs: [ADR-0023, ADR-0028]
---

# Sprint 01 workflow scheduling operations evidence

> Historical checkpoint: this T0373 artifact proves manual dispatch only. B0015/commit `098ce27` later added durable jobs and an optional Manager worker; see `DURABLE_WORKFLOW_SCHEDULER_IMPLEMENTATION.md`. The retained T0373 JSON is not evidence for the later worker.

## Claims boundary

`make lab-workflow-schedule-ops` passed against a unique fresh 20-migration Manager/PostgreSQL project. It proved future `scheduledFor` persistence, schedule removal, early-execution denial, direct execution only after due time, disabled due-batch denial, database persistence across a Manager restart, and enabled explicit `run-due` dispatch. All unschedule, execute, and run-due calls sent zero body bytes.

The execution provider was the process-local mock provider. It exposes no DNS listener. This is control-plane operational evidence, not PowerDNS, dnsdist, Unbound, Agent, DNS publication, propagation, client-query, production, release, GA, offline, or clean-target ARM64 evidence.

Classification: `VERIFIED_RUNTIME`, `VERIFIED_TEST`, `VERIFIED_LAB`.

## Runtime scenario matrix

| Scenario | Verified result |
|---|---|
| Schedule then unschedule | The Scheduled timestamp and history were persisted without execution; unschedule restored Approved, cleared timing, and left zero workflow executions, provider zones, or serving claims. |
| Due direct execute | An early call returned `SCHEDULE_NOT_DUE`; reaching due time produced no execution; a separate explicit bodyless execute succeeded. |
| Restart and run-due | Disabled run-due returned `WORKFLOW_SCHEDULER_DISABLED`; the schedule survived Manager restart; a bounded two-second no-auto-run observation passed; enabled explicit bodyless run-due succeeded. |
| Persistence and audit | PostgreSQL request, item, execution, zone, workflow-event, due-list, and audit assertions passed. |
| Provider boundary | Only the process-local mock projection changed. Restart reset that projection while PostgreSQL execution state remained durable. |
| Cleanup | The exact project retained zero containers, volumes, and networks after teardown. |

Evidence:

- `scripts/dev/lab-workflow-schedule-ops.sh`
- `services/manager-api/internal/api/server.go`: schedule, unschedule, due-list, run-due, and execute handlers
- `services/manager-api/internal/store/workflow_postgres.go`: durable scheduling and due-list operations
- `.hexdns-airgap-work/workflow-schedule-ops-evidence/t0373-4bac9408-1784042536-90724.json`

## Execution identity and retained evidence

| Field | Accepted value |
|---|---|
| Command | `make lab-workflow-schedule-ops` |
| Run/project | `t0373-4bac9408-1784042536-90724` / `hexdns_t0373_4bac9408_1784042536_90724` |
| HEAD / branch | `4bac9408ce1a8da6f38923869b417b0eaf5e5b42` / `codex/hexdns-v1-architecture-maturity` |
| Source fingerprint | `339aee50cf53b010de4e31251e0d65ae913ae0fe0e09a3a59c51049fe975d494` |
| Harness SHA-256 | `00a9b254a6e6d1b80276799fdd8707248e42244e81f067a71113ded26ef31580` |
| Manager image | `sha256:7be3e4afd6dc9551a7743a65d3c490ad5591d4b3ccab28b20259115ddac3f714` |
| PostgreSQL image | `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777` |
| Operations client image | `sha256:d4ade318f25f6ca4b2f450d20f29ada044704b19b98dd07cb498644ec07041fc` |
| Runtime | 2026-07-14 15:22:16Z–15:23:52Z; 96 seconds; exit 0 |
| Retained JSON | `.hexdns-airgap-work/workflow-schedule-ops-evidence/t0373-4bac9408-1784042536-90724.json`; mode `0600`; SHA-256 `e71d935478d724d5bbd839fee0fa9de801a55ad4cc8f15d12a437184a146517b` |

The final exact aggregate `make frontend-quality-all` run `t0395-4bac9408-92780` passed build, lint, browser preparation, artifact scans, and 46/46 contracts with zero skipped, flaky, or unexpected results. Its sanitized evidence is `.hexdns-airgap-work/frontend-quality-evidence/t0395-4bac9408-92780.json`, mode `0600`, SHA-256 `bf06326b692f4bbeff43f287d908ca35ebe5a813ab6c948c7637be5855e25dee`. An independent cleanup invocation again found zero exact-project containers, volumes, or networks.

### Retained-evidence wording erratum

The accepted JSON records `opsClientDisabledPhase` and `opsClientEnabledRestartPhase` as `healthy`. The operations client image and generated service define no Docker healthcheck, so those two values must not be cited as Docker-health evidence. The run did prove that the container was running and that internal client `exec` requests reached Manager readiness; `running_and_exec_verified` is the exact supported classification. The current harness emits that value and a focused validator prevents reintroducing the overclaim. A fresh current-fingerprint runtime artifact is still required before any superseding evidence identity is accepted; this erratum does not manufacture a new pass.

## Security and isolation

The Manager and non-root operations client used internal-only backend/frontend networks with no Manager host port. The client had a read-only root, all capabilities dropped, `no-new-privileges`, bounded memory/PIDs, and a no-exec temporary filesystem. Requester and operator were distinct principals. Credentials were generated into private temporary files and supplied through standard input; retained evidence contains none. Manager logs passed an exact generated/runtime credential-value scan. That check is not a generic secret scanner.

Compose startup used bounded waits. Database commands used connection, statement, and outer-process deadlines. The due wait had an absolute deadline. Image pulling was disabled. Source fingerprint and HEAD remained unchanged. Cleanup was project-scoped and independently rechecked. Four independent reviews accepted the code, API/SQL assertions, security boundary, and final retained evidence.

## Test-first history

The first invocation against an older approved quality image failed before resource creation because its source-fingerprint approval no longer matched the new harness. After rebuilding the immutable local image, the first complete run passed. A later evidence-policy test intentionally failed because the JSON lacked required Docker run context. The harness then added command/result, timestamp/duration, branch/dirty, Compose/flag, readiness, test-total, failure, and diagnostic fields; the focused validator passed and the final run above superseded the earlier artifact.

Classification: `VERIFIED_TEST`.

## Recovery and remaining non-passes

No activated DNS generation existed, so DNS rollback is not applicable. The isolated project was destroyed after proving database restart persistence. The two-second observation is bounded evidence only and cannot prove arbitrary-duration behavior.

T0370 still owns malformed, forbidden, conflict, timeout, and controlled-failure endpoint QA. T0371 owns stable cross-layer promotion. T0372/T0378 own real-role browser acceptance. Schedule decoding remains unbounded and weak for duplicate/trailing JSON; bodyless Manager handlers still ignore supplied bytes; schedule/unschedule/run-due lack retained response replay; and run-due lacks durable claims, leases, concurrency ownership, retry policy, and restart recovery. The DNS Admin operator was provisioned directly in the isolated fixture database, not through a production user-provisioning journey. Manager/container production hardening and real DNS publication remain unverified.

Product, release, and GA remain **NO-GO / UNVERIFIED**.
